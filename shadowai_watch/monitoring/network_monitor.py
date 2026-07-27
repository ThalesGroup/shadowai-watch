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

from shadowai_watch.models import AuditEvent, EventType, ProcessInfo
from shadowai_watch.util.proc_net import get_all_connections, ConnectionInfo

log = logging.getLogger(__name__)

_PROC_ERRORS = (FileNotFoundError, ProcessLookupError, PermissionError, OSError)


class NetworkMonitor:
    """Monitors ongoing network connections from tracked process trees."""

    def __init__(self):
        self._dns_cache: dict[str, str] = {}
        # Track seen connections as (pid, remote_ip, remote_port) to avoid re-emitting
        self._seen: set[tuple[int, str, int]] = set()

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
                continue
            self._seen.add(conn_key)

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
        if ip in self._dns_cache:
            return self._dns_cache[ip]
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            hostname = ip
        self._dns_cache[ip] = hostname
        return hostname

    def forget_agent(self, tree_pids: set[int]):
        self._seen = {
            (pid, ip, port) for pid, ip, port in self._seen if pid not in tree_pids
        }
