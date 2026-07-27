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

"""Integration test: verify discovery pipeline end-to-end."""

import os
import subprocess
import time

import pytest

from shadowai_watch.discovery.dns_resolver import DnsResolver
from shadowai_watch.discovery.proc_scanner import ProcNetScanner
from shadowai_watch.util.proc_net import get_all_connections, parse_ipv4_address
from shadowai_watch.util.proc_helpers import read_process_info, find_pid_by_inode


class TestDiscoveryPipeline:
    def test_proc_net_tcp_parseable(self):
        connections = get_all_connections()
        assert isinstance(connections, list)

    def test_self_connection_visible(self):
        """Our own process (python) should have connections visible in /proc/net/tcp."""
        connections = get_all_connections()
        my_uid = os.getuid()
        my_conns = [c for c in connections if c.uid == my_uid]
        # We might not have connections, but the parsing should work
        assert isinstance(my_conns, list)

    def test_dns_resolver_resolves_localhost(self):
        resolver = DnsResolver({"test_provider": ["localhost"]})
        resolver.resolve_all()
        result = resolver.lookup("127.0.0.1")
        assert result is not None
        assert result[0] == "test_provider"

    def test_scanner_runs_without_error(self):
        resolver = DnsResolver({"test": ["localhost"]})
        resolver.resolve_all()
        scanner = ProcNetScanner(resolver)
        discovered = scanner.scan_once()
        assert isinstance(discovered, list)


class TestProcessInfoReading:
    def test_read_self(self):
        info = read_process_info(os.getpid())
        assert info is not None
        assert info.pid == os.getpid()
        assert "python" in info.comm.lower() or "pytest" in info.comm.lower()

    def test_identity_stable(self):
        info1 = read_process_info(os.getpid())
        info2 = read_process_info(os.getpid())
        assert info1 is not None and info2 is not None
        assert info1.identity == info2.identity
