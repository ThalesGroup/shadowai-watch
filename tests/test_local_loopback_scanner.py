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

"""Tests for LocalLoopbackScanner.

We inject synthetic /proc/net/tcp results via `get_all_connections` and a
synthetic PID resolver, mirroring the pattern used elsewhere for the
proc-net scanner tests.
"""

from __future__ import annotations

import pytest

from shadowai_watch.discovery import local_loopback_scanner as lls
from shadowai_watch.discovery.local_loopback_scanner import LocalLoopbackScanner
from shadowai_watch.discovery.vendors import KnownVendor, VendorStore
from shadowai_watch.models import ConnectionInfo, ProcessInfo


@pytest.fixture
def store(tmp_path):
    s = VendorStore(
        tmp_path / "known.jsonl", tmp_path / "ignored.jsonl",
        seed_local=[("ollama", (11434,)), ("vllm", (8000,))],
    )
    s.load()
    return s


def _conn(remote_ip: str, remote_port: int, inode: int, state: str = "ESTABLISHED"):
    return ConnectionInfo(
        local_ip="127.0.0.1", local_port=44444,
        remote_ip=remote_ip, remote_port=remote_port,
        inode=inode, uid=1000, state=state,
    )


def _proc(pid: int) -> ProcessInfo:
    return ProcessInfo(
        pid=pid, ppid=1, uid=1000, comm="curl",
        cmdline=["curl", "http://127.0.0.1:11434/api/generate"],
        exe_path="/usr/bin/curl", cwd="/tmp", start_time=99999 + pid,
    )


class TestLocalLoopbackScanner:
    def _patch(self, monkeypatch, conns, inode_to_pid):
        monkeypatch.setattr(lls, "get_all_connections", lambda: conns)
        monkeypatch.setattr(
            lls, "find_all_pids_by_inodes",
            lambda inodes, candidate_pids=None: {
                i: p for i, p in inode_to_pid.items() if i in inodes
            },
        )
        # Skip the proc-tree walk; return the pid itself.
        monkeypatch.setattr(lls, "walk_to_root_agent", lambda pid: pid)
        # Give a canned ProcessInfo for whatever pid we're asked about.
        monkeypatch.setattr(lls, "read_process_info", _proc)

    def test_loopback_v4_hit(self, store, monkeypatch):
        self._patch(
            monkeypatch,
            conns=[_conn("127.0.0.1", 11434, inode=101)],
            inode_to_pid={101: 4242},
        )
        scanner = LocalLoopbackScanner(store)
        hits = scanner.scan_once()
        assert len(hits) == 1
        proc, provider, domain = hits[0]
        assert proc.pid == 4242
        assert provider == "ollama"
        assert domain == "local:ollama:127.0.0.1:11434"

    def test_loopback_v6_hit(self, store, monkeypatch):
        self._patch(
            monkeypatch,
            conns=[_conn("::1", 8000, inode=202)],
            inode_to_pid={202: 5000},
        )
        scanner = LocalLoopbackScanner(store)
        hits = scanner.scan_once()
        assert len(hits) == 1
        _, provider, domain = hits[0]
        assert provider == "vllm"
        assert domain == "local:vllm:::1:8000"

    def test_non_loopback_ignored(self, store, monkeypatch):
        # Same port, remote IP → must NOT match.
        self._patch(
            monkeypatch,
            conns=[_conn("10.0.0.5", 11434, inode=303)],
            inode_to_pid={303: 6000},
        )
        scanner = LocalLoopbackScanner(store)
        assert scanner.scan_once() == []

    def test_unknown_port_ignored(self, store, monkeypatch):
        self._patch(
            monkeypatch,
            conns=[_conn("127.0.0.1", 9999, inode=404)],
            inode_to_pid={404: 7000},
        )
        scanner = LocalLoopbackScanner(store)
        assert scanner.scan_once() == []

    def test_non_live_state_ignored(self, store, monkeypatch):
        self._patch(
            monkeypatch,
            conns=[_conn("127.0.0.1", 11434, inode=505, state="TIME_WAIT")],
            inode_to_pid={505: 8000},
        )
        scanner = LocalLoopbackScanner(store)
        assert scanner.scan_once() == []

    def test_dedupe_within_agent_lifetime(self, store, monkeypatch):
        # Same (pid, start_time) → should be reported once, then suppressed.
        self._patch(
            monkeypatch,
            conns=[_conn("127.0.0.1", 11434, inode=606)],
            inode_to_pid={606: 4242},
        )
        scanner = LocalLoopbackScanner(store)
        assert len(scanner.scan_once()) == 1
        assert scanner.scan_once() == []

        # After forget_agent(), the same identity can be reported again.
        scanner.forget_agent((4242, 99999 + 4242))
        assert len(scanner.scan_once()) == 1

    def test_is_available(self, store):
        assert LocalLoopbackScanner(store).is_available() is True
