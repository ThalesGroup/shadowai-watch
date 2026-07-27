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

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

from shadowai_watch.export.queue import ExportQueue

log = logging.getLogger(__name__)


class FileExportWorker:
    """Drains the export queue and writes envelopes to a JSONL file."""

    def __init__(
        self,
        queue: ExportQueue,
        output_path: Path,
        batch_size: int = 50,
        batch_interval: float = 2.0,
    ):
        self._queue = queue
        self._output_path = output_path
        self._batch_size = batch_size
        self._batch_interval = batch_interval

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self):
        self._output_path.parent.mkdir(parents=True, exist_ok=True)
        self._queue.load_spool()

        self._thread = threading.Thread(
            target=self._run,
            name="file-export-worker",
            daemon=True,
        )
        self._thread.start()
        log.info("File export worker started -> %s", self._output_path)

    def stop(self, timeout: float = 5.0):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

        spooled = self._queue.spool_remaining()
        if spooled:
            log.info("Spooled %d remaining events to disk on shutdown", spooled)

    def _run(self):
        while not self._stop.is_set():
            batch = self._queue.drain_batch(
                max_items=self._batch_size,
                timeout=self._batch_interval,
            )
            if not batch:
                continue

            self._write_batch(batch)

    def _write_batch(self, batch: list[dict[str, Any]]):
        try:
            fd = os.open(
                str(self._output_path),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                0o600,
            )
            try:
                lines = "".join(
                    json.dumps(envelope, default=str) + "\n"
                    for envelope in batch
                )
                os.write(fd, lines.encode("utf-8"))
            finally:
                os.close(fd)
            log.debug("Wrote %d events to %s", len(batch), self._output_path)
        except OSError as e:
            log.warning("Failed to write export file: %s", e)
            self._queue.spool_batch(batch)
