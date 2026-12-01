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

"""AF_PACKET-based SNI sniffer backend.

Opens a raw `AF_PACKET` socket bound to all interfaces, attaches a classic
BPF filter that narrows the kernel-side stream to TLS ClientHellos
(TCP dst :443, first byte 0x16) and DNS responses (UDP src :53), then
parses each packet's payload using `tls_dns_parsers`. PID attribution
reuses the existing `/proc/net/tcp` inode lookup primitive.

Requires CAP_NET_RAW (or root). The backend reports `is_available() ==
False` when the cap is missing so the orchestrator can skip it cleanly.
"""

from __future__ import annotations

import ctypes
import errno
import logging
import socket
import struct
import threading
import time
from typing import Callable

from shadowai_watch.discovery.base import DiscoveryBackend
from shadowai_watch.discovery.vendors import VendorStore
from shadowai_watch.discovery.tls_dns_parsers import (
    parse_client_hello,
    parse_dns_response,
)
from shadowai_watch.discovery.tls_reassembly import (
    ClientHelloReassembler,
    declared_record_len,
    is_client_hello_start,
)
from shadowai_watch.models import ProcessInfo
from shadowai_watch.util.proc_helpers import (
    find_all_pids_by_inodes,
    read_cmdline,
    read_process_info,
    walk_to_root_agent,
)
from shadowai_watch.util.proc_net import get_all_connections

log = logging.getLogger(__name__)

ETH_P_ALL = 0x0003
SO_ATTACH_FILTER = 26

# Kernel-side classic-BPF program. Accepts a packet iff:
#   (IPv4 AND TCP AND dst_port == 443) OR (IPv4 AND UDP AND src_port == 53)
#
# Each tuple is `(code, jt, jf, k)` — see `struct sock_filter`.
# Jump targets are forward offsets *past the next instruction*.
_BPF_FILTER = [
    (0x28, 0, 0, 12),         # i=0  ldh  [12]                ; ethertype
    (0x15, 0, 12, 0x0800),    # i=1  jeq  IPv4 jt=0 jf=REJECT
    (0x30, 0, 0, 23),         # i=2  ldb  [23]                ; ip proto
    (0x15, 0, 4, 0x06),       # i=3  jeq  6  (TCP) jt=0 jf=i=8
    (0xb1, 0, 0, 14),         # i=4  ldxb 4*([14]&0xf)        ; X = IP header len
    (0x48, 0, 0, 16),         # i=5  ldh  [x+16]              ; TCP dst port
    (0x15, 6, 7, 443),        # i=6  jeq  443 jt=ACCEPT jf=REJECT
    (0x05, 0, 0, 6),          # i=7  ja   REJECT              ; safety fall-through
    (0x30, 0, 0, 23),         # i=8  ldb  [23]                ; reload proto
    (0x15, 0, 4, 0x11),       # i=9  jeq  17 (UDP) jf=REJECT
    (0xb1, 0, 0, 14),         # i=10 ldxb 4*([14]&0xf)
    (0x48, 0, 0, 14),         # i=11 ldh  [x+14]              ; UDP src port
    (0x15, 0, 1, 53),         # i=12 jeq  53 jt=ACCEPT jf=REJECT
    (0x06, 0, 0, 0xFFFFFFFF), # i=13 ret  0xFFFFFFFF          ; accept whole packet
    (0x06, 0, 0, 0),          # i=14 ret  0                   ; drop
]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.c_void_p),
    ]


def _build_filter_buffer() -> tuple[ctypes.Array, _SockFprog]:
    raw = b"".join(struct.pack("HBBI", *insn) for insn in _BPF_FILTER)
    buf = ctypes.create_string_buffer(raw, len(raw))
    prog = _SockFprog(len=len(_BPF_FILTER), filter=ctypes.addressof(buf))
    return buf, prog


class SniSniffer(DiscoveryBackend):
    """Capture TLS ClientHellos and DNS responses, dispatch agent discoveries.

    `_observed_dns` is a rolling IP→domain cache populated from DNS
    responses; it's a fallback for the rare case where a TLS ClientHello
    has no SNI extension. Capped at a fixed size to bound memory.
    """

    _DNS_CACHE_MAX = 4096

    def __init__(self, vendors: VendorStore, *, interface: str | None = None):
        self._vendors = vendors
        self._interface = interface
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._callback: Callable[[ProcessInfo, str, str], None] | None = None
        self._seen_agents: set[tuple[int, int]] = set()
        self._observed_dns: dict[str, tuple[str, float]] = {}
        # ClientHellos longer than one segment (post-quantum key shares) are
        # buffered per flow until complete; bounded, see tls_reassembly.
        self._reasm = ClientHelloReassembler()
        self._filter_buf = None  # keep alive to prevent the pointer being freed

    def is_available(self) -> bool:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        except (PermissionError, OSError) as e:
            if isinstance(e, OSError) and e.errno not in (errno.EPERM, errno.EACCES):
                log.debug("AF_PACKET probe failed: %s", e)
            return False
        s.close()
        return True

    def start(self, on_agent_found: Callable[[ProcessInfo, str, str], None]) -> None:
        self._callback = on_agent_found
        self._sock = socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
        )
        if self._interface:
            self._sock.bind((self._interface, ETH_P_ALL))
        self._attach_filter(self._sock)
        self._sock.settimeout(1.0)
        self._thread = threading.Thread(target=self._loop, daemon=True, name="sni-sniffer")
        self._thread.start()
        log.info("SNI sniffer started%s", f" on {self._interface}" if self._interface else "")

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def scan_once(self) -> list[tuple[ProcessInfo, str, str]]:
        # Event-driven backend; orchestrator should not call this. Return
        # empty for protocol compatibility.
        return []

    def forget_agent(self, identity: tuple[int, int]) -> None:
        self._seen_agents.discard(identity)

    def _attach_filter(self, sock: socket.socket) -> None:
        buf, prog = _build_filter_buffer()
        self._filter_buf = buf
        sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, bytes(prog))

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                packet = self._sock.recv(65535)
            except socket.timeout:
                self._reap_abandoned(sweep=True)
                continue
            except OSError as e:
                if not self._stop.is_set():
                    log.warning("AF_PACKET recv error: %s", e)
                return
            try:
                self._handle_packet(packet)
            except Exception as e:
                log.debug("packet handler error: %s", e)

    def _handle_packet(self, packet: bytes) -> None:
        if len(packet) < 14 + 20:
            return
        if packet[12:14] != b"\x08\x00":
            return  # not IPv4 — kernel filter should have dropped this already
        ihl = (packet[14] & 0x0F) * 4
        proto = packet[14 + 9]
        ip_start = 14
        ip_end = ip_start + ihl
        src_ip = socket.inet_ntoa(packet[ip_start + 12:ip_start + 16])
        dst_ip = socket.inet_ntoa(packet[ip_start + 16:ip_start + 20])

        if proto == 6:  # TCP
            if ip_end + 20 > len(packet):
                return
            data_off = (packet[ip_end + 12] >> 4) * 4
            src_port = struct.unpack(">H", packet[ip_end:ip_end + 2])[0]
            dst_port = struct.unpack(">H", packet[ip_end + 2:ip_end + 4])[0]
            seq = struct.unpack(">I", packet[ip_end + 4:ip_end + 8])[0]
            flags = packet[ip_end + 13]
            payload = packet[ip_end + data_off:]
            if dst_port != 443:
                return
            key = (src_ip, src_port, dst_ip, dst_port)
            if self._reasm.has_flow(key):
                hello = self._reasm.feed(key, seq, flags, payload)
                self._reap_abandoned()
                if hello is not None:
                    sni = parse_client_hello(hello) or self._lookup_dns_cache(dst_ip)
                    if sni:
                        self._on_tls_connect(src_ip, src_port, dst_ip, sni)
                return
            if not payload:
                return
            sni = parse_client_hello(payload)
            if not sni and is_client_hello_start(payload) \
                    and declared_record_len(payload) > len(payload):
                # SNI may be in a later segment: buffer instead of falling back
                # to the (less precise) DNS cache now.
                self._reasm.start(key, seq, payload)
                self._reap_abandoned()
                return
            if not sni:
                sni = self._lookup_dns_cache(dst_ip)
            if not sni:
                return
            self._on_tls_connect(src_ip, src_port, dst_ip, sni)
        elif proto == 17:  # UDP
            if ip_end + 8 > len(packet):
                return
            src_port = struct.unpack(">H", packet[ip_end:ip_end + 2])[0]
            if src_port != 53:
                return
            payload = packet[ip_end + 8:]
            self._on_dns_response(payload)

    def _reap_abandoned(self, sweep: bool = False) -> None:
        """DNS-cache fallback for flows whose ClientHello never completed."""
        if sweep:
            self._reasm.expire()
        for src_ip, src_port, dst_ip, _ in self._reasm.pop_abandoned():
            sni = self._lookup_dns_cache(dst_ip)
            if sni:
                self._on_tls_connect(src_ip, src_port, dst_ip, sni)

    def _on_dns_response(self, payload: bytes) -> None:
        result = parse_dns_response(payload)
        if result is None:
            return
        qname, ips = result
        now = time.monotonic()
        for ip in ips:
            self._observed_dns[ip] = (qname, now)
        if len(self._observed_dns) > self._DNS_CACHE_MAX:
            # Drop oldest 25% of entries
            cutoff = sorted(self._observed_dns.values(), key=lambda v: v[1])[
                self._DNS_CACHE_MAX // 4
            ][1]
            self._observed_dns = {
                k: v for k, v in self._observed_dns.items() if v[1] > cutoff
            }

    def lookup_domain(self, ip: str) -> str | None:
        """Return the domain observed (via DNS response or SNI) for a dest IP.

        Populated for any observed answer/SNI, not just known vendors, so it is
        usable as a general IP->domain enrichment source for network events.
        """
        entry = self._observed_dns.get(ip)
        return entry[0] if entry else None

    def _lookup_dns_cache(self, ip: str) -> str | None:
        return self.lookup_domain(ip)

    def _on_tls_connect(self, src_ip: str, src_port: int, dst_ip: str, sni: str) -> None:
        if self._vendors.is_ignored(sni):
            return

        inode = self._inode_for_local_endpoint(src_ip, src_port, dst_ip)
        if inode is None:
            return
        pid = find_all_pids_by_inodes({inode}).get(inode)
        if pid is None:
            return

        cmdline = read_cmdline(pid) or []
        match = self._vendors.match_known(sni, cmdline)
        if match is None:
            return

        root_pid = walk_to_root_agent(pid)
        proc_info = read_process_info(root_pid)
        if proc_info is None:
            return
        if proc_info.identity in self._seen_agents:
            return
        self._seen_agents.add(proc_info.identity)

        log.info(
            "sni: discovered agent PID %d (%s) -> %s (%s)",
            root_pid, " ".join(proc_info.cmdline[:3]), sni, match.name,
        )
        if self._callback is not None:
            self._callback(proc_info, match.name, sni)

    def _inode_for_local_endpoint(
        self, local_ip: str, local_port: int, remote_ip: str
    ) -> int | None:
        for conn in get_all_connections():
            if conn.local_port == local_port and conn.remote_ip == remote_ip:
                return conn.inode
        # Fallback: match on local port alone (covers cases where the
        # remote endpoint is observed before /proc/net/tcp catches up)
        for conn in get_all_connections():
            if conn.local_port == local_port and conn.state == "ESTABLISHED":
                return conn.inode
        return None
