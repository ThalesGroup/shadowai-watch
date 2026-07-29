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
import time
from pathlib import Path

from shadowai_watch.export.queue import ExportQueue
from shadowai_watch.export.file_worker import FileExportWorker


def _envelope(seq: int = 0) -> dict:
    return {"schema_version": "1.0", "seq": seq, "event": {"event_type": "test"}}


class TestFileExportWorker:
    def test_writes_envelopes_to_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "export.jsonl"
            q = ExportQueue(max_size=100)
            worker = FileExportWorker(
                queue=q,
                output_path=output,
                batch_size=10,
                batch_interval=0.2,
            )

            for i in range(5):
                q.enqueue(_envelope(i))

            worker.start()

            deadline = time.monotonic() + 5
            while q.pending_count() > 0 and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop()

            assert output.exists()
            with open(output) as f:
                lines = f.readlines()
            assert len(lines) == 5
            for i, line in enumerate(lines):
                obj = json.loads(line)
                assert obj["seq"] == i
                assert obj["schema_version"] == "1.0"

    def test_appends_across_batches(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "export.jsonl"
            q = ExportQueue(max_size=100)
            worker = FileExportWorker(
                queue=q,
                output_path=output,
                batch_size=2,
                batch_interval=0.2,
            )

            for i in range(3):
                q.enqueue(_envelope(i))

            worker.start()

            deadline = time.monotonic() + 5
            while q.pending_count() > 0 and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop()

            with open(output) as f:
                lines = f.readlines()
            assert len(lines) == 3

    def test_creates_parent_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "nested" / "dir" / "export.jsonl"
            q = ExportQueue(max_size=100)
            worker = FileExportWorker(
                queue=q,
                output_path=output,
                batch_interval=0.2,
            )

            q.enqueue(_envelope())
            worker.start()

            deadline = time.monotonic() + 5
            while q.pending_count() > 0 and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop()

            assert output.exists()
            assert len(output.read_text().strip().splitlines()) == 1

    def test_graceful_stop_writes_pending(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "export.jsonl"
            q = ExportQueue(max_size=100)
            worker = FileExportWorker(
                queue=q,
                output_path=output,
                batch_size=10,
                batch_interval=0.2,
            )

            for i in range(5):
                q.enqueue(_envelope(i))

            worker.start()

            deadline = time.monotonic() + 5
            while q.pending_count() > 0 and time.monotonic() < deadline:
                time.sleep(0.1)

            worker.stop(timeout=2.0)

            with open(output) as f:
                lines = f.readlines()
            assert len(lines) == 5
