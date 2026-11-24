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

from __future__ import annotations

import logging
import os
import socket
import time
from collections import OrderedDict

from shadowai_watch.models import AuditEvent, EventType, ProcessInfo
from shadowai_watch.util.proc_net import get_all_connections, ConnectionInfo

log = logging.getLogger(__name__)

_PROC_ERRORS = (FileNotFoundError, ProcessLookupError, PermissionError, OSError)

# Bounds for per-agent state (sw-39). Both caches used to grow for the whole
# life of an agent: one _seen entry per (child pid, ip, port) and one DNS entry
# per remote IP, so a long-running browser agent leaked a few MB per day.
DEFAULT_SEEN_MAX = 4096
DEFAULT_RDNS_MAX = 4096
DEFAULT_RDNS_TTL = 3600.0


class NetworkMonitor:
    """Monitors ongoing network connections from tracked process trees."""

    def __init__(
        self,
        *,
        seen_max: int = DEFAULT_SEEN_MAX,
        rdns_max: int = DEFAULT_RDNS_MAX,
        rdns_ttl: float = DEFAULT_RDNS_TTL,
        clock=time.monotonic,
    ):
        """
        `_seen` is an LRU of (pid, remote_ip, remote_port) already reported,
        capped at `seen_max`. Every scan that still sees a connection refreshes
        it, so a live connection is only evicted if `seen_max` OTHER connections
        were seen more recently. Edge case: once evicted, a connection that is
        still open is reported once more (the audit log's own deduplicator
        usually suppresses that as well).

        `_dns_cache` is an LRU of ip -> (reverse-DNS name, resolved_at), capped
        at `rdns_max`; entries older than `rdns_ttl` seconds are resolved again.
        """
        self._seen_max = max(1, seen_max)
        self._rdns_max = max(1, rdns_max)
        self._rdns_ttl = rdns_ttl
        self._clock = clock
        self._dns_cache: "OrderedDict[str, tuple[str, float]]" = OrderedDict()
        self._seen: "OrderedDict[tuple[int, str, int], None]" = OrderedDict()

    def scan(self, agent_pid: int, agent_start_time: int, tree_pids: set[int]) -> list[AuditEvent]:
        """Scan for network connections from any process in the tree."""
        # Build inode-to-pid map for this agent's tree
        tree_inodes: dict[int, int] = {}  # inode -> pid
        for pid in tree_pids:
            fd_dir = f"/proc/{pid}/fd"
            try:
                for entry in os.listdir(fd_dir):
                    try:
                        link = os.readlink(f"{fd_dir}/{entry}")
                        if link.startswith("socket:["):
                            inode = int(link[8:-1])
                            tree_inodes[inode] = pid
                    except _PROC_ERRORS:
                        continue
            except _PROC_ERRORS:
                continue

        if not tree_inodes:
            return []

        all_connections = get_all_connections()
        events = []

        for conn in all_connections:
            if conn.inode not in tree_inodes:
                continue
            if conn.state != "ESTABLISHED":
                continue

            owning_pid = tree_inodes[conn.inode]
            conn_key = (owning_pid, conn.remote_ip, conn.remote_port)

            if conn_key in self._seen:
                self._seen.move_to_end(conn_key)   # still open: keep it fresh
                continue
            self._seen[conn_key] = None
            if len(self._seen) > self._seen_max:
                self._seen.popitem(last=False)     # least recently seen

            hostname = self._reverse_dns(conn.remote_ip)

            events.append(
                AuditEvent(
                    timestamp=AuditEvent.now(),
                    event_type=EventType.NETWORK_CONNECTION,
                    agent_pid=agent_pid,
                    agent_start_time=agent_start_time,
                    data={
                        "process_pid": owning_pid,
                        "remote_ip": conn.remote_ip,
                        "remote_port": conn.remote_port,
                        "remote_hostname": hostname,
                        "local_port": conn.local_port,
                        "state": conn.state,
                    },
                )
            )

        return events

    def _reverse_dns(self, ip: str) -> str:
        now = self._clock()
        hit = self._dns_cache.get(ip)
        if hit is not None and now - hit[1] < self._rdns_ttl:
            self._dns_cache.move_to_end(ip)
            return hit[0]
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            hostname = ip
        self._dns_cache[ip] = (hostname, now)
        self._dns_cache.move_to_end(ip)
        while len(self._dns_cache) > self._rdns_max:
            self._dns_cache.popitem(last=False)
        return hostname

    def forget_agent(self, tree_pids: set[int]):
        for key in [k for k in self._seen if k[0] in tree_pids]:
            del self._seen[key]
