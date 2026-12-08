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

"""CO-RE eBPF discovery + tree-internal network monitoring.

Loads the prebuilt ``connect.bpf.o`` (kprobe/kretprobe on tcp_v4_connect /
tcp_v6_connect) via libbpf — relocated against the running kernel's BTF at load
time, so no on-host compiler, kernel headers, or BCC are needed. See
``bpf/build.sh``.

Emits every outbound TCP connect from processes in the ``tracked_pids`` BPF map
(fed by the orchestrator as agents are discovered), plus every connect to port
443 from untracked processes (used for first-seen discovery of LLM API traffic).
The public DiscoveryBackend interface is unchanged.
"""

from __future__ import annotations

import logging
import socket
import struct
import threading
from typing import Callable

from shadowai_watch.discovery.dns_resolver import DnsResolver
from shadowai_watch.discovery.vendors import VendorStore
from shadowai_watch.models import ProcessInfo
from shadowai_watch.util import libbpf_loader
from shadowai_watch.util.proc_helpers import read_cmdline, read_process_info, walk_to_root_agent

log = logging.getLogger(__name__)

_OBJ = "connect"
_PROGS = [
    "tcp_v4_connect_entry",
    "tcp_v4_connect_ret",
    "tcp_v6_connect_entry",
    "tcp_v6_connect_ret",
    "handle_fork",  # in-kernel fork tracking (closes the fork->connect race)
]
# In-kernel cleanup of exited processes (B4). Optional so an object built
# before handle_exit existed still loads; the map then only shrinks via the
# orchestrator's userspace pruning.
_OPTIONAL_PROGS = ("handle_exit",)
_MAP_TRACKED = "tracked_pids"
_MAP_EVENTS = "events"

# struct connect_event_t {
#   u32 pid, uid, daddr_v4; u16 dport; u8 family, _pad; u8 daddr_v6[16];
# }  — see connect.bpf.c. Little-endian, natural alignment:
#   pid(4) uid(4) daddr_v4(4) dport(2) family(1) pad(1) daddr_v6(16) = 32 bytes
_EVENT_FMT = "=IIIHBB16s"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)


class EbpfConnectProbe:
    """eBPF-based discovery: intercepts tcp_v4_connect/tcp_v6_connect.

    Structurally satisfies discovery.base.DiscoveryBackend.
    """

    def __init__(self, dns_resolver: DnsResolver, vendors: VendorStore | None = None):
        self._dns = dns_resolver
        self._vendors = vendors
        self._obj: libbpf_loader.BpfObject | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._on_agent_found: Callable[[ProcessInfo, str, str], None] | None = None
        self._on_tracked_connect: Callable[[int, str, int], None] | None = None
        self._tracked_pids: set[int] = set()
        self._seen_agents: set[tuple[int, int]] = set()
        # Human-readable reason set by is_available() when it returns False, so
        # the CLI can tell the operator exactly what to fix.
        self.unavailable_reason: str | None = None

    def is_available(self) -> bool:
        """Prove the prebuilt object loads and attaches on this kernel.

        Loading exercises CO-RE relocation of ``struct sock`` and attaches the
        tcp_*_connect kprobes — exactly where a kernel mismatch would surface.
        Requires root/CAP_BPF (and CAP_NET_ADMIN for the kprobes).
        """
        reason = libbpf_loader.try_load(_OBJ, _PROGS, _OPTIONAL_PROGS)
        self.unavailable_reason = reason
        if reason is not None:
            log.debug("EbpfConnectProbe unavailable: %s", reason)
            return False
        return True

    def start(self, on_agent_found: Callable[[ProcessInfo, str, str], None]) -> None:
        self._on_agent_found = on_agent_found

        obj = libbpf_loader.BpfObject(_OBJ)
        obj.open()
        obj.load()
        obj.attach_all(_PROGS, _OPTIONAL_PROGS)
        obj.open_ringbuf(_MAP_EVENTS, self._handle_sample)
        self._obj = obj

        # Flush any PIDs registered before the object was loaded.
        for pid in self._tracked_pids:
            obj.map_update_u32_u8(_MAP_TRACKED, pid, 1)

        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="ebpf-connect"
        )
        self._thread.start()
        log.info("eBPF connect probe started")

    def set_tracked_connect_callback(
        self, callback: Callable[[int, str, int], None]
    ) -> None:
        """Register a callback fired for connects from PIDs in tracked_pids.

        Signature: `callback(pid, remote_ip, remote_port)`. Fires on every
        outbound TCP connect from a tracked PID, regardless of destination
        (localhost, RFC1918, port 5000, etc.).
        """
        self._on_tracked_connect = callback

    def add_tracked_pid(self, pid: int) -> None:
        self._tracked_pids.add(pid)
        if self._obj is not None:
            self._obj.map_update_u32_u8(_MAP_TRACKED, pid, 1)

    def remove_tracked_pid(self, pid: int) -> None:
        self._tracked_pids.discard(pid)
        if self._obj is not None:
            self._obj.map_delete_u32(_MAP_TRACKED, pid)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._obj:
            self._obj.close()
            self._obj = None

    def scan_once(self) -> list[tuple[ProcessInfo, str, str]]:
        return []

    def _poll_loop(self):
        while not self._stop.is_set():
            try:
                rc = self._obj.poll(100)
                if rc < 0:
                    log.error("eBPF connect poll error rc=%d", rc)
                    break
            except Exception as e:
                log.error("eBPF connect poll error: %s", e)
                break

    def _handle_sample(self, data: bytes):
        if len(data) < _EVENT_SIZE:
            return
        pid, uid, daddr_v4, dport, family, _pad, daddr_v6 = struct.unpack_from(
            _EVENT_FMT, data, 0
        )

        if family == 2:  # AF_INET
            # skc_daddr is network-order bytes in kernel memory; read natively
            # into daddr_v4, so re-packing native recovers those exact bytes
            # (which inet_ntoa expects). Packing big-endian here would reverse
            # them (127.0.0.1 -> 1.0.0.127).
            ip_str = socket.inet_ntoa(struct.pack("=I", daddr_v4))
        elif family == 10:  # AF_INET6
            ip_str = socket.inet_ntop(socket.AF_INET6, daddr_v6)
        else:
            return

        port = dport

        # Tracked-tree connect: emit unconditionally to the orchestrator.
        if pid in self._tracked_pids and self._on_tracked_connect is not None:
            try:
                self._on_tracked_connect(pid, ip_str, port)
            except Exception:
                log.warning("tracked-connect callback failed", exc_info=True)
            # Don't return: a tracked PID hitting a known LLM endpoint should
            # still update discovery state (e.g., first-time provider match).

        # Discovery path: only interested in 443 to known LLM endpoints.
        if port != 443:
            return

        result = self._dns.lookup(ip_str)
        if result is None:
            return

        provider, domain = result

        root_pid = walk_to_root_agent(pid)
        proc_info = read_process_info(root_pid)
        if proc_info is None:
            return

        if proc_info.identity in self._seen_agents:
            return

        if self._vendors is not None:
            if self._vendors.is_ignored(domain):
                return
            match = self._vendors.match_known(
                domain, proc_info.cmdline or read_cmdline(pid) or []
            )
            if match is None:
                return
            provider = match.name

        self._seen_agents.add(proc_info.identity)
        log.info(
            "eBPF: discovered agent PID %d (%s) -> %s (%s)",
            root_pid, " ".join(proc_info.cmdline[:3]), domain, provider,
        )

        if self._on_agent_found:
            self._on_agent_found(proc_info, provider, domain)

    def forget_agent(self, identity: tuple[int, int]):
        self._seen_agents.discard(identity)
