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
from pathlib import Path

from shadowai_watch.export.queue import ExportQueue


def _envelope(seq: int = 0) -> dict:
    return {"schema_version": "1.0", "seq": seq, "event": {"event_type": "test"}}


class TestExportQueue:
    def test_enqueue_dequeue(self):
        q = ExportQueue(max_size=10)
        env = _envelope()
        assert q.enqueue(env)
        result = q.dequeue(timeout=0.1)
        assert result == env

    def test_dequeue_empty_returns_none(self):
        q = ExportQueue(max_size=10)
        assert q.dequeue(timeout=0.1) is None

    def test_drain_batch(self):
        q = ExportQueue(max_size=100)
        for i in range(5):
            q.enqueue(_envelope(i))

        batch = q.drain_batch(max_items=3, timeout=0.1)
        assert len(batch) == 3
        assert batch[0]["seq"] == 0

        batch2 = q.drain_batch(max_items=10, timeout=0.1)
        assert len(batch2) == 2

    def test_drain_batch_empty(self):
        q = ExportQueue(max_size=10)
        batch = q.drain_batch(max_items=10, timeout=0.1)
        assert batch == []

    def test_pending_count(self):
        q = ExportQueue(max_size=100)
        assert q.pending_count() == 0
        q.enqueue(_envelope())
        assert q.pending_count() == 1


class TestExportQueueSpool:
    def test_overflow_to_spool(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=2, spool_file=spool)

            q.enqueue(_envelope(0))
            q.enqueue(_envelope(1))
            assert q.enqueue(_envelope(2))

            assert spool.exists()
            with open(spool) as f:
                lines = f.readlines()
            assert len(lines) == 1
            assert json.loads(lines[0])["seq"] == 2

    def test_load_spool(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            with open(spool, "w") as f:
                f.write(json.dumps(_envelope(10)) + "\n")
                f.write(json.dumps(_envelope(11)) + "\n")

            q = ExportQueue(max_size=100, spool_file=spool)
            loaded = q.load_spool()
            assert loaded == 2
            assert q.pending_count() == 2
            assert not spool.exists()

    def test_spool_max_size(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=1, spool_file=spool, spool_max_size=50)

            q.enqueue(_envelope(0))
            q.enqueue(_envelope(1))
            q.enqueue(_envelope(2))

            with open(spool) as f:
                lines = f.readlines()
            assert len(lines) >= 1

    def test_spool_remaining(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=100, spool_file=spool)
            q.enqueue(_envelope(0))
            q.enqueue(_envelope(1))

            spooled = q.spool_remaining()
            assert spooled == 2
            assert q.pending_count() == 0
            assert spool.exists()

    def test_spool_batch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=100, spool_file=spool)

            batch = [_envelope(0), _envelope(1)]
            count = q.spool_batch(batch)
            assert count == 2

            with open(spool) as f:
                lines = f.readlines()
            assert len(lines) == 2

    def test_spool_file_permissions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            spool = Path(tmpdir) / "spool.jsonl"
            q = ExportQueue(max_size=1, spool_file=spool)
            q.enqueue(_envelope(0))
            q.enqueue(_envelope(1))

            import os
            stat = os.stat(spool)
            assert stat.st_mode & 0o777 == 0o600

    def test_no_spool_without_file(self):
        q = ExportQueue(max_size=1, spool_file=None)
        q.enqueue(_envelope(0))
        assert not q.enqueue(_envelope(1))
