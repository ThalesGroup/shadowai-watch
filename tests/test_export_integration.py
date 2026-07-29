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

from shadowai_watch.audit.event_log import EventLog
from shadowai_watch.export.envelope import EnvelopeBuilder
from shadowai_watch.export.host_info import HostInfo
from shadowai_watch.export.queue import ExportQueue
from shadowai_watch.export.worker import ExportWorker
from shadowai_watch.models import AuditEvent, EventType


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


def _start_server():
    server = HTTPServer(("127.0.0.1", 0), _CollectingHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    port = server.server_address[1]
    return server, port


class TestExportIntegration:
    def test_end_to_end_pipeline(self):
        """Events written to EventLog flow through the export pipeline to the HTTP server."""
        _CollectingHandler.received = []
        server, port = _start_server()

        try:
            host_info = HostInfo(host_id="int-test-host", boot_id="int-test-boot", hostname="int-test")
            builder = EnvelopeBuilder(host_info)
            queue = ExportQueue(max_size=100)
            worker = ExportWorker(
                queue=queue,
                endpoint_url=f"http://127.0.0.1:{port}/api/v1/events",
                batch_size=10,
                batch_interval=0.3,
            )

            def on_write(envelope: dict):
                queue.enqueue(envelope)

            with tempfile.TemporaryDirectory() as tmpdir:
                log_path = Path(tmpdir) / "test.jsonl"
                elog = EventLog(log_path, on_write=on_write, envelope_builder=builder)
                elog.open()
                worker.start()

                events = [
                    AuditEvent(
                        timestamp=AuditEvent.now(),
                        event_type=EventType.AGENT_DISCOVERED,
                        agent_pid=1000,
                        agent_start_time=50000,
                        data={"agent_cmdline": ["python"], "agent_uid": 1000, "llm_provider": "openai"},
                    ),
                    AuditEvent(
                        timestamp=AuditEvent.now(),
                        event_type=EventType.COMMAND_EXECUTED,
                        agent_pid=1000,
                        agent_start_time=50000,
                        data={"process_pid": 1001, "process_cmdline": ["ls", "-la"], "agent_uid": 1000, "process_tree_depth": 1},
                    ),
                    AuditEvent(
                        timestamp=AuditEvent.now(),
                        event_type=EventType.FILE_MODIFIED,
                        agent_pid=1000,
                        agent_start_time=50000,
                        data={"path": "/tmp/test.txt", "operation": "create", "agent_uid": 1000},
                    ),
                ]

                for event in events:
                    elog.write(event)

                import time
                # Wait until all 3 events have been received, not just the
                # first batch — the worker may flush a partial batch first, and
                # asserting on a single batch races the remaining events.
                def _received_event_count():
                    return sum(
                        len(b["events"]) for b in _CollectingHandler.received
                    )

                deadline = time.monotonic() + 5
                while _received_event_count() < 3 and time.monotonic() < deadline:
                    time.sleep(0.05)

                worker.stop()
                elog.close()

            assert len(_CollectingHandler.received) >= 1

            exported_events = []
            for batch in _CollectingHandler.received:
                assert batch["batch_size"] == len(batch["events"])
                exported_events.extend(batch["events"])

            assert len(exported_events) == 3
            exported_events.sort(key=lambda e: e["seq"])

            assert exported_events[0]["schema_version"] == "1.0"
            assert exported_events[0]["host"]["host_id"] == "int-test-host"
            assert exported_events[0]["host"]["hostname"] == "int-test"
            assert exported_events[0]["session_id"] == builder.session_id
            assert exported_events[0]["event"]["event_type"] == "agent_discovered"
            assert exported_events[0]["event"]["agent_pid"] == 1000
            assert exported_events[0]["event"]["agent_uid"] == 1000
            assert exported_events[0]["event"]["llm_provider"] == "openai"

            assert exported_events[1]["event"]["event_type"] == "command_executed"
            assert exported_events[1]["event"]["process_tree_depth"] == 1

            assert exported_events[2]["event"]["event_type"] == "file_modified"
            assert exported_events[2]["event"]["path"] == "/tmp/test.txt"

            assert exported_events[0]["seq"] == 0
            assert exported_events[1]["seq"] == 1
            assert exported_events[2]["seq"] == 2

            all_same_agent_session = set(e["agent_session_id"] for e in exported_events)
            assert len(all_same_agent_session) == 1

        finally:
            server.shutdown()

    def test_local_log_still_written(self):
        """Export pipeline does not interfere with local JSONL writing."""
        host_info = HostInfo(host_id="test", boot_id="test", hostname="test")
        builder = EnvelopeBuilder(host_info)
        queue = ExportQueue(max_size=100)

        def on_write(envelope: dict):
            queue.enqueue(envelope)

        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "test.jsonl"
            elog = EventLog(log_path, on_write=on_write, envelope_builder=builder)
            elog.open()

            event = AuditEvent(
                timestamp=AuditEvent.now(),
                event_type=EventType.COMMAND_EXECUTED,
                agent_pid=100,
                agent_start_time=5000,
                data={"process_pid": 101, "process_cmdline": ["ls"]},
            )
            assert elog.write(event)
            elog.close()

            with open(log_path) as f:
                lines = f.readlines()
            assert len(lines) == 1
            parsed = json.loads(lines[0])
            # Local file stores the same envelope shape as the dashboard.
            assert parsed["schema_version"] == "1.0"
            assert parsed["event"]["event_type"] == "command_executed"

            assert queue.pending_count() == 1
