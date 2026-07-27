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
from typing import Callable

from shadowai_watch.discovery.base import DiscoveryBackend
from shadowai_watch.discovery.dns_resolver import DnsResolver
from shadowai_watch.discovery.vendors import VendorStore
from shadowai_watch.models import ProcessInfo
from shadowai_watch.util.proc_net import get_all_connections
from shadowai_watch.util.proc_helpers import (
    find_all_pids_by_inodes,
    read_cmdline,
    read_process_info,
    walk_to_root_agent,
)

log = logging.getLogger(__name__)

# Connection states a process is still attributable for. ESTABLISHED alone
# misses short-lived flows that have already begun teardown by scan time;
# widening to setup/teardown states catches sub-second LLM API calls that
# would otherwise slip through the polling window.
_LIVE_STATES = frozenset({
    "ESTABLISHED",
    "SYN_SENT",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "CLOSE_WAIT",
    "CLOSING",
    "LAST_ACK",
})


class ProcNetScanner:
    """Polling-based discovery: scans /proc/net/tcp for connections to LLM providers."""

    def __init__(self, dns_resolver: DnsResolver, vendors: VendorStore | None = None):
        self._dns = dns_resolver
        self._vendors = vendors
        self._seen_agents: set[tuple[int, int]] = set()  # (pid, start_time) of already-reported agents
        self._callback: Callable[[ProcessInfo, str, str], None] | None = None

    def start(self, on_agent_found: Callable[[ProcessInfo, str, str], None]) -> None:
        self._callback = on_agent_found

    def stop(self) -> None:
        self._callback = None

    def is_available(self) -> bool:
        return True

    def scan_once(self) -> list[tuple[ProcessInfo, str, str]]:
        known_ips = self._dns.get_known_ips()
        if not known_ips:
            return []

        connections = get_all_connections()

        matching_inodes: dict[int, tuple[str, str, str]] = {}
        for conn in connections:
            if conn.state not in _LIVE_STATES:
                continue
            if conn.remote_port != 443:
                continue
            if conn.remote_ip in known_ips:
                provider_info = self._dns.lookup(conn.remote_ip)
                if provider_info:
                    provider, domain = provider_info
                    matching_inodes[conn.inode] = (provider, domain, conn.remote_ip)

        if not matching_inodes:
            return []

        inode_to_pid = find_all_pids_by_inodes(set(matching_inodes.keys()))

        discovered = []
        for inode, pid in inode_to_pid.items():
            root_pid = walk_to_root_agent(pid)
            proc_info = read_process_info(root_pid)
            if proc_info is None:
                continue

            if proc_info.identity in self._seen_agents:
                continue

            provider, domain, remote_ip = matching_inodes[inode]

            if self._vendors is not None:
                if self._vendors.is_ignored(domain):
                    continue
                match = self._vendors.match_known(
                    domain, proc_info.cmdline or read_cmdline(pid) or []
                )
                if match is None:
                    continue
                provider = match.name

            self._seen_agents.add(proc_info.identity)
            log.info(
                "Discovered agent PID %d (%s) -> %s (%s)",
                root_pid, " ".join(proc_info.cmdline[:3]), domain, provider,
            )
            discovered.append((proc_info, provider, domain))

            if self._callback:
                self._callback(proc_info, provider, domain)

        return discovered

    def forget_agent(self, identity: tuple[int, int]):
        self._seen_agents.discard(identity)
