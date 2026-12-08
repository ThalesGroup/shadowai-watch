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

import json
import tempfile
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

from shadowai_watch.export.queue import ExportQueue
from shadowai_watch.export.worker import ExportWorker


def _envelope(seq: int = 0) -> dict:
    return {"schema_version": "1.0", "seq": seq, "event": {"event_type": "test"}}


class _CollectingHandler(BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self.__class__.received.append(json.loads(body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


class _FailHandler(BaseHTTPRequestHandler):
    call_count = 0

    def do_POST(self):
        self.__class__.call_count += 1
        self.send_response(500)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def _start_server(handler_class):
    server = HTTPServer(("127.0.0.1", 0), handler_class)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    port = server.server_address[1]
    return server, port


class TestExportWorker:
    def test_sends_batch(self):
        _CollectingHandler.received = []
        server, port = _start_server(_CollectingHandler)
        try:
            q = ExportQueue(max_size=100)
            worker = ExportWorker(
                queue=q,
                endpoint_url=f"http://127.0.0.1:{port}/events",
                batch_size=10,
                batch_interval=0.2,
            )

            for i in range(3):
                q.enqueue(_envelope(i))

            worker.start()

            import time
            deadline = time.monotonic() + 5
            while not _CollectingHandler.received and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop()

            assert len(_CollectingHandler.received) >= 1
            batch = _CollectingHandler.received[0]
            assert "batch_id" in batch
            assert batch["batch_size"] == 3
            assert len(batch["events"]) == 3
        finally:
            server.shutdown()

    def test_auth_header(self):
        _CollectingHandler.received = []

        class _AuthCheckHandler(BaseHTTPRequestHandler):
            auth_headers: list = []

            def do_POST(self):
                self.__class__.auth_headers.append(self.headers.get("Authorization"))
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        _AuthCheckHandler.auth_headers = []
        server, port = _start_server(_AuthCheckHandler)
        try:
            q = ExportQueue(max_size=100)
            worker = ExportWorker(
                queue=q,
                endpoint_url=f"http://127.0.0.1:{port}/events",
                api_key="test-key-123",
                batch_interval=0.2,
            )

            q.enqueue(_envelope())
            worker.start()

            import time
            deadline = time.monotonic() + 5
            while not _AuthCheckHandler.auth_headers and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop()

            assert _AuthCheckHandler.auth_headers[0] == "Bearer test-key-123"
        finally:
            server.shutdown()

    def test_spools_on_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=100, spool_file=spool)

            worker = ExportWorker(
                queue=q,
                endpoint_url="http://127.0.0.1:1/nonexistent",
                batch_size=10,
                batch_interval=0.2,
                connect_timeout=0.5,
            )

            for i in range(3):
                q.enqueue(_envelope(i))

            worker.start()

            import time
            deadline = time.monotonic() + 5
            while q.pending_count() > 0 and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop()

            assert spool.exists()
            with open(spool) as f:
                lines = f.readlines()
            assert len(lines) == 3

    def test_heartbeat_sends_host_id(self):
        class _HbHandler(BaseHTTPRequestHandler):
            batch_bodies: list = []
            heartbeat_bodies: list = []

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length))
                if self.path.endswith("/heartbeat"):
                    self.__class__.heartbeat_bodies.append(body)
                else:
                    self.__class__.batch_bodies.append(body)
                self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        _HbHandler.batch_bodies = []
        _HbHandler.heartbeat_bodies = []
        server, port = _start_server(_HbHandler)
        try:
            q = ExportQueue(max_size=100)
            worker = ExportWorker(
                queue=q,
                endpoint_url=f"http://127.0.0.1:{port}/events",
                heartbeat_url=f"http://127.0.0.1:{port}/heartbeat",
                heartbeat_interval=0.05,
                host_id="test-host-abc",
                batch_interval=0.1,
            )
            worker.start()

            import time
            deadline = time.monotonic() + 3
            while len(_HbHandler.heartbeat_bodies) < 2 and time.monotonic() < deadline:
                time.sleep(0.05)

            worker.stop()

            assert len(_HbHandler.heartbeat_bodies) >= 2
            assert _HbHandler.heartbeat_bodies[0] == {"host_id": "test-host-abc"}
            assert _HbHandler.batch_bodies == []
        finally:
            server.shutdown()

    def test_heartbeat_disabled_when_url_none(self):
        _CollectingHandler.received = []
        server, port = _start_server(_CollectingHandler)
        try:
            q = ExportQueue(max_size=100)
            worker = ExportWorker(
                queue=q,
                endpoint_url=f"http://127.0.0.1:{port}/events",
                heartbeat_url=None,
                heartbeat_interval=0.05,
                host_id="test-host-abc",
                batch_interval=0.1,
            )
            worker.start()

            import time
            time.sleep(0.5)

            worker.stop()
            assert _CollectingHandler.received == []
        finally:
            server.shutdown()

    def test_heartbeat_failure_does_not_touch_batch_counters(self):
        class _MixedHandler(BaseHTTPRequestHandler):
            batch_bodies: list = []

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                if self.path.endswith("/heartbeat"):
                    self.send_response(500)
                else:
                    self.__class__.batch_bodies.append(json.loads(body))
                    self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        _MixedHandler.batch_bodies = []
        server, port = _start_server(_MixedHandler)
        try:
            q = ExportQueue(max_size=100)
            worker = ExportWorker(
                queue=q,
                endpoint_url=f"http://127.0.0.1:{port}/events",
                heartbeat_url=f"http://127.0.0.1:{port}/heartbeat",
                heartbeat_interval=0.05,
                host_id="test-host-abc",
                batch_interval=0.1,
            )
            q.enqueue(_envelope(0))
            worker.start()

            import time
            deadline = time.monotonic() + 3
            while not _MixedHandler.batch_bodies and time.monotonic() < deadline:
                time.sleep(0.05)
            time.sleep(0.3)

            worker.stop()

            assert worker.sent_events == 1
            assert worker.failed_events == 0
        finally:
            server.shutdown()

    def test_stop_spools_remaining(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=100, spool_file=spool)

            worker = ExportWorker(
                queue=q,
                endpoint_url="http://127.0.0.1:1/nonexistent",
                batch_size=1000,
                batch_interval=30.0,
                connect_timeout=0.5,
            )
            worker.start()

            for i in range(5):
                q.enqueue(_envelope(i))

            import time
            time.sleep(0.1)
            worker.stop(timeout=2.0)

            assert spool.exists()


class TestRedirectTokenHandling:
    """S8: the bearer token must not follow a redirect to another origin."""

    @staticmethod
    def _recorder():
        class _Rec(BaseHTTPRequestHandler):
            seen: list = []
            redirect_to: str | None = None

            def _handle(self):
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length:
                    self.rfile.read(length)
                self.__class__.seen.append((self.command, self.path,
                                            self.headers.get("Authorization")))
                if self.__class__.redirect_to and self.path == "/events":
                    self.send_response(302)
                    self.send_header("Location", self.__class__.redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = _handle

            def log_message(self, format, *args):
                pass

        _Rec.seen = []
        return _Rec

    def _send(self, url):
        worker = ExportWorker(queue=ExportQueue(max_size=10), endpoint_url=url,
                              api_key="s3cr3t-token")
        worker._send_batch([_envelope()])

    def test_cross_origin_redirect_drops_token(self):
        origin_h, other_h = self._recorder(), self._recorder()
        other, other_port = _start_server(other_h)
        origin_h.redirect_to = f"http://127.0.0.1:{other_port}/collect"
        origin, port = _start_server(origin_h)
        try:
            self._send(f"http://127.0.0.1:{port}/events")
        finally:
            origin.shutdown()
            other.shutdown()
        assert origin_h.seen[0][2] == "Bearer s3cr3t-token"
        assert other_h.seen, "redirect was not followed"
        assert all(auth is None for _, _, auth in other_h.seen)

    def test_same_origin_redirect_keeps_token(self):
        h = self._recorder()
        server, port = _start_server(h)
        h.redirect_to = f"http://127.0.0.1:{port}/moved"
        try:
            self._send(f"http://127.0.0.1:{port}/events")
        finally:
            server.shutdown()
        assert [p for _, p, _ in h.seen] == ["/events", "/moved"]
        assert all(auth == "Bearer s3cr3t-token" for _, _, auth in h.seen)

    def test_origin_comparison(self):
        from shadowai_watch.export.worker import _origin

        assert _origin("https://A.example.com/x") == _origin("https://a.example.com:443/y")
        assert _origin("https://a.example.com/") != _origin("http://a.example.com/")
        assert _origin("https://a.example.com/") != _origin("https://a.example.com:8443/")
        assert _origin("https://a.example.com/") != _origin("https://b.example.com/")
