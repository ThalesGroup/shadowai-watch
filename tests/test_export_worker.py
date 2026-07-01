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
