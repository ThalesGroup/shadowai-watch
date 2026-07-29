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
        monitor = NetworkMonitor()
        monitor._seen = {
            (123, "1.2.3.4", 443),
            (123, "5.6.7.8", 80),
            (456, "1.2.3.4", 443),
        }
        monitor.forget_agent({123})
        assert monitor._seen == {(456, "1.2.3.4", 443)}

    def test_scan_returns_empty_when_tree_has_no_sockets(self):
        # A synthetic pid with no open sockets. tree_inodes will be empty
        # so the scan short-circuits before touching /proc/net/tcp.
        monitor = NetworkMonitor()
        events = monitor.scan(
            agent_pid=999999999, agent_start_time=0, tree_pids={999999999}
        )
        assert events == []
