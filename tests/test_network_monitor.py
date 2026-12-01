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

import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from shadowai_watch.models import EventType
from shadowai_watch.monitoring.network_monitor import NetworkMonitor
from shadowai_watch.util.proc_helpers import read_process_info


class _SilentHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def _start_server():
    server = HTTPServer(("127.0.0.1", 0), _SilentHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, server.server_address[1]


class TestNetworkMonitor:
    def test_scan_reports_established_connection(self, monkeypatch):
        # Avoid a real reverse-DNS lookup during scan.
        monkeypatch.setattr(
            socket, "gethostbyaddr",
            lambda ip: ("localhost", [], [ip]),
        )

        server, port = _start_server()
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                monitor = NetworkMonitor()
                events = monitor.scan(
                    agent_pid=os.getpid(),
                    agent_start_time=info.start_time,
                    tree_pids={os.getpid()},
                )
                assert any(
                    e.data.get("remote_port") == port for e in events
                ), f"no NETWORK_CONNECTION for 127.0.0.1:{port}; got {[e.data for e in events]}"
                match = next(
                    e for e in events if e.data.get("remote_port") == port
                )
                assert match.event_type == EventType.NETWORK_CONNECTION
                assert match.agent_pid == os.getpid()
                assert match.data["remote_ip"] == "127.0.0.1"
                assert match.data["process_pid"] == os.getpid()
                assert match.data["state"] == "ESTABLISHED"
            finally:
                sock.close()
        finally:
            server.shutdown()

    def test_scan_dedups_same_connection(self, monkeypatch):
        monkeypatch.setattr(
            socket, "gethostbyaddr",
            lambda ip: ("localhost", [], [ip]),
        )
        server, port = _start_server()
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            try:
                monitor = NetworkMonitor()
                first = monitor.scan(
                    os.getpid(), info.start_time, {os.getpid()}
                )
                second = monitor.scan(
                    os.getpid(), info.start_time, {os.getpid()}
                )
                # First scan may or may not include this connection depending
                # on kernel timing, but the second must never re-emit anything
                # the first already reported.
                first_keys = {
                    (e.data["process_pid"], e.data["remote_ip"], e.data["remote_port"])
                    for e in first
                }
                second_keys = {
                    (e.data["process_pid"], e.data["remote_ip"], e.data["remote_port"])
                    for e in second
                }
                assert first_keys.isdisjoint(second_keys)
            finally:
                sock.close()
        finally:
            server.shutdown()

    def test_forget_agent_purges_seen(self):
        from collections import OrderedDict

        monitor = NetworkMonitor()
        monitor._seen = OrderedDict.fromkeys([
            (123, "1.2.3.4", 443),
            (123, "5.6.7.8", 80),
            (456, "1.2.3.4", 443),
        ])
        monitor.forget_agent({123})
        assert list(monitor._seen) == [(456, "1.2.3.4", 443)]

    def test_scan_returns_empty_when_tree_has_no_sockets(self):
        # A synthetic pid with no open sockets. tree_inodes will be empty
        # so the scan short-circuits before touching /proc/net/tcp.
        monitor = NetworkMonitor()
        events = monitor.scan(
            agent_pid=999999999, agent_start_time=0, tree_pids={999999999}
        )
        assert events == []



# --- sw-39: bounded per-agent caches ------------------------------------------


class _FakeProc:
    """Drive NetworkMonitor.scan() without /proc: one socket per pid."""

    def __init__(self, monkeypatch):
        from shadowai_watch.monitoring import network_monitor as nm

        self.conns = []
        self.lookups = []
        monkeypatch.setattr(nm.os, "listdir", lambda path: ["3"])
        monkeypatch.setattr(nm.os, "readlink",
                            lambda path: f"socket:[{path.split('/')[2]}]")
        monkeypatch.setattr(nm, "get_all_connections", lambda: self.conns)

        def rdns(ip):
            self.lookups.append(ip)
            return (f"host-{ip}.example.net", [], [ip])

        monkeypatch.setattr(nm.socket, "gethostbyaddr", rdns)

    def conn(self, pid, ip, port=443):
        from shadowai_watch.util.proc_net import ConnectionInfo

        return ConnectionInfo(local_ip="192.0.2.1", local_port=40000 + pid % 20000,
                              remote_ip=ip, remote_port=port, inode=pid, uid=1000,
                              state="ESTABLISHED")


class TestBoundedSeen:
    def test_size_bound_enforced_under_churn(self, monkeypatch):
        fp = _FakeProc(monkeypatch)
        mon = NetworkMonitor(seen_max=100)
        for pid in range(1000, 6000):                 # 5,000 short-lived children
            fp.conns = [fp.conn(pid, "198.51.100.7")]
            assert len(mon.scan(1, 1, {pid})) == 1
            assert len(mon._seen) <= 100
        assert len(mon._seen) == 100

    def test_eviction_is_least_recently_seen(self, monkeypatch):
        fp = _FakeProc(monkeypatch)
        mon = NetworkMonitor(seen_max=3)
        for pid in (1, 2, 3):
            fp.conns = [fp.conn(pid, "198.51.100.7")]
            mon.scan(1, 1, {pid})
        fp.conns = [fp.conn(1, "198.51.100.7")]       # pid 1 seen again: refreshed
        mon.scan(1, 1, {1})
        fp.conns = [fp.conn(4, "198.51.100.7")]       # evicts the oldest: pid 2
        mon.scan(1, 1, {4})
        assert [k[0] for k in mon._seen] == [3, 1, 4]

    def test_seen_connection_still_deduplicates(self, monkeypatch):
        fp = _FakeProc(monkeypatch)
        mon = NetworkMonitor(seen_max=10)
        fp.conns = [fp.conn(7, "198.51.100.7")]
        assert len(mon.scan(1, 1, {7})) == 1
        for _ in range(50):                           # open connection, rescanned
            assert mon.scan(1, 1, {7}) == []

    def test_live_connection_survives_churn_while_rescanned(self, monkeypatch):
        """A connection seen on every scan stays fresh, so churn of other
        children never evicts it and it is never re-reported."""
        fp = _FakeProc(monkeypatch)
        mon = NetworkMonitor(seen_max=5)
        live = fp.conn(7, "198.51.100.7")
        reports = 0
        for pid in range(100, 400):
            fp.conns = [live, fp.conn(pid, "198.51.100.8")]
            events = mon.scan(1, 1, {7, pid})
            reports += sum(1 for e in events if e.data["process_pid"] == 7)
        assert reports == 1

    def test_evicted_open_connection_is_reported_once_more(self, monkeypatch):
        """Documented edge case once an entry has been evicted."""
        fp = _FakeProc(monkeypatch)
        mon = NetworkMonitor(seen_max=1)
        fp.conns = [fp.conn(7, "198.51.100.7")]
        assert len(mon.scan(1, 1, {7})) == 1
        fp.conns = [fp.conn(8, "198.51.100.8")]
        mon.scan(1, 1, {8})                           # evicts pid 7's entry
        fp.conns = [fp.conn(7, "198.51.100.7")]
        assert len(mon.scan(1, 1, {7})) == 1


class TestBoundedReverseDns:
    def test_cached_within_ttl(self, monkeypatch):
        fp = _FakeProc(monkeypatch)
        clock = [0.0]
        mon = NetworkMonitor(rdns_ttl=3600, clock=lambda: clock[0])
        assert mon._reverse_dns("198.51.100.7") == "host-198.51.100.7.example.net"
        clock[0] = 3599
        mon._reverse_dns("198.51.100.7")
        assert fp.lookups == ["198.51.100.7"]

    def test_ttl_expiry_resolves_again(self, monkeypatch):
        fp = _FakeProc(monkeypatch)
        clock = [0.0]
        mon = NetworkMonitor(rdns_ttl=3600, clock=lambda: clock[0])
        mon._reverse_dns("198.51.100.7")
        clock[0] = 3600
        mon._reverse_dns("198.51.100.7")
        assert fp.lookups == ["198.51.100.7", "198.51.100.7"]

    def test_size_bound_and_lru_order(self, monkeypatch):
        fp = _FakeProc(monkeypatch)
        mon = NetworkMonitor(rdns_max=3)
        for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
            mon._reverse_dns(ip)
        mon._reverse_dns("198.51.100.1")              # refresh .1
        mon._reverse_dns("198.51.100.4")              # evicts .2
        assert list(mon._dns_cache) == ["198.51.100.3", "198.51.100.1", "198.51.100.4"]
        for i in range(5000):
            mon._reverse_dns(f"203.0.113.{i % 250}")
        assert len(mon._dns_cache) == 3

    def test_failed_lookup_cached_as_ip(self, monkeypatch):
        from shadowai_watch.monitoring import network_monitor as nm

        _FakeProc(monkeypatch)

        def boom(ip):
            raise OSError("no PTR")

        monkeypatch.setattr(nm.socket, "gethostbyaddr", boom)
        mon = NetworkMonitor()
        assert mon._reverse_dns("198.51.100.9") == "198.51.100.9"
        assert mon._dns_cache["198.51.100.9"][0] == "198.51.100.9"


def test_agent_state_uses_config_bounds(tmp_path, monkeypatch):
    from shadowai_watch.config import ExportConfig, ShadowAIWatchConfig
    from shadowai_watch.monitoring import orchestrator as orch_mod

    class _NoInotify:
        def add_watch_recursive(self, *a, **k):
            return 0

        def close(self):
            pass

    monkeypatch.setattr(orch_mod, "InotifyWatcher", _NoInotify)
    cfg = ShadowAIWatchConfig(log_file=tmp_path / "a.jsonl",
                              export=ExportConfig(spool_file=tmp_path / "s.jsonl"),
                              net_seen_max=7, rdns_cache_max=9, rdns_cache_ttl=60.0)
    from shadowai_watch.models import ProcessInfo, TrackedAgent

    root = ProcessInfo(pid=1, ppid=0, uid=0, comm="a", cmdline=["a"], exe_path="/a",
                       cwd="", start_time=1)
    state = orch_mod.AgentState(TrackedAgent(root=root, provider="p", domain="d"), cfg)
    nm = state.network_monitor
    assert (nm._seen_max, nm._rdns_max, nm._rdns_ttl) == (7, 9, 60.0)
