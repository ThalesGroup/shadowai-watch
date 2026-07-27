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

"""Discovery backend for locally-hosted LLM runtimes.

Watches `/proc/net/tcp` and `/proc/net/tcp6` for outbound TCP flows to a
loopback address (127.0.0.1 or ::1) whose destination port matches a
vendor with `local=True` in the catalog — typically Ollama on 11434,
LM Studio on 1234, llama.cpp server on 8080, vLLM on 8000, etc.

Complements `ProcNetScanner`, which is hard-coded to remote-vendor traffic
on port 443. This backend is polling-only; local daemons hold long-lived
HTTP keep-alives so a sub-second scan interval catches them reliably.
"""

from __future__ import annotations

import logging
from typing import Callable

from shadowai_watch.discovery.vendors import VendorStore
from shadowai_watch.models import ProcessInfo
from shadowai_watch.util.proc_net import get_all_connections
from shadowai_watch.util.proc_helpers import (
    find_all_pids_by_inodes,
    read_process_info,
    walk_to_root_agent,
)

log = logging.getLogger(__name__)

_LOOPBACK_IPS = frozenset({"127.0.0.1", "::1"})

_LIVE_STATES = frozenset({
    "ESTABLISHED",
    "SYN_SENT",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "CLOSE_WAIT",
    "CLOSING",
    "LAST_ACK",
})


class LocalLoopbackScanner:
    """Polling-only backend. The orchestrator drives it via scan_once() from
    the main loop; there is no event-driven start() side-channel."""

    def __init__(self, vendors: VendorStore):
        self._vendors = vendors
        self._seen_agents: set[tuple[int, int]] = set()

    def start(self, on_agent_found: Callable[[ProcessInfo, str, str], None]) -> None:
        # No-op: polling backends deliver hits through scan_once()'s return
        # value; the callback path is reserved for event-driven backends.
        pass

    def stop(self) -> None:
        pass

    def is_available(self) -> bool:
        return True

    def scan_once(self) -> list[tuple[ProcessInfo, str, str]]:
        connections = get_all_connections()

        # inode -> (vendor_name, remote_ip, remote_port)
        matching_inodes: dict[int, tuple[str, str, int]] = {}
        for conn in connections:
            if conn.state not in _LIVE_STATES:
                continue
            if conn.remote_ip not in _LOOPBACK_IPS:
                continue
            vendor = self._vendors.match_local(conn.remote_port)
            if vendor is None:
                continue
            matching_inodes[conn.inode] = (
                vendor.name, conn.remote_ip, conn.remote_port,
            )

        if not matching_inodes:
            return []

        inode_to_pid = find_all_pids_by_inodes(set(matching_inodes.keys()))

        discovered: list[tuple[ProcessInfo, str, str]] = []
        for inode, pid in inode_to_pid.items():
            root_pid = walk_to_root_agent(pid)
            proc_info = read_process_info(root_pid)
            if proc_info is None:
                continue
            if proc_info.identity in self._seen_agents:
                continue

            vendor_name, remote_ip, remote_port = matching_inodes[inode]
            domain = f"local:{vendor_name}:{remote_ip}:{remote_port}"

            self._seen_agents.add(proc_info.identity)
            log.info(
                "Discovered local-LLM agent PID %d (%s) -> %s",
                root_pid, " ".join(proc_info.cmdline[:3]), domain,
            )
            discovered.append((proc_info, vendor_name, domain))

        return discovered

    def forget_agent(self, identity: tuple[int, int]) -> None:
        self._seen_agents.discard(identity)
