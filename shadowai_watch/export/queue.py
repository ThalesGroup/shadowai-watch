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
import queue
import threading
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)


class ExportQueue:
    def __init__(
        self,
        max_size: int = 5000,
        spool_file: Path | None = None,
        spool_max_size: int = 50 * 1024 * 1024,
    ):
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_size)
        self._spool_file = spool_file
        self._spool_max_size = spool_max_size
        self._spool_lock = threading.Lock()

    def enqueue(self, envelope: dict[str, Any]) -> bool:
        try:
            self._queue.put_nowait(envelope)
            return True
        except queue.Full:
            return self._spool_write(envelope)

    def dequeue(self, timeout: float = 2.0) -> dict[str, Any] | None:
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain_batch(self, max_items: int, timeout: float = 2.0) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []

        first = self.dequeue(timeout=timeout)
        if first is None:
            return batch
        batch.append(first)

        while len(batch) < max_items:
            try:
                item = self._queue.get_nowait()
                batch.append(item)
            except queue.Empty:
                break

        return batch

    def pending_count(self) -> int:
        return self._queue.qsize()

    def load_spool(self) -> int:
        if self._spool_file is None or not self._spool_file.exists():
            return 0

        count = 0
        with self._spool_lock:
            try:
                with open(self._spool_file) as f:
                    for line in f:
                        try:
                            envelope = json.loads(line)
                            self._queue.put_nowait(envelope)
                            count += 1
                        except (json.JSONDecodeError, queue.Full):
                            continue
                self._spool_file.unlink(missing_ok=True)
            except OSError as e:
                log.warning("Failed to read spool file: %s", e)

        if count:
            log.info("Loaded %d events from spool file", count)
        return count

    def spool_remaining(self) -> int:
        count = 0
        while True:
            try:
                item = self._queue.get_nowait()
                if self._spool_write(item):
                    count += 1
            except queue.Empty:
                break
        return count

    def spool_batch(self, batch: list[dict[str, Any]]) -> int:
        count = 0
        for item in batch:
            if self._spool_write(item):
                count += 1
        return count

    def _spool_write(self, envelope: dict[str, Any]) -> bool:
        if self._spool_file is None:
            return False

        with self._spool_lock:
            try:
                self._spool_file.parent.mkdir(parents=True, exist_ok=True)

                if self._spool_file.exists():
                    size = self._spool_file.stat().st_size
                    if size >= self._spool_max_size:
                        log.warning("Spool file at max size (%d bytes), dropping event", size)
                        return False

                fd = os.open(
                    str(self._spool_file),
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                    0o600,
                )
                try:
                    line = json.dumps(envelope, default=str) + "\n"
                    os.write(fd, line.encode("utf-8"))
                finally:
                    os.close(fd)
                return True
            except OSError as e:
                log.warning("Failed to write to spool: %s", e)
                return False

    def spool_size(self) -> int:
        if self._spool_file is None or not self._spool_file.exists():
            return 0
        try:
            return self._spool_file.stat().st_size
        except OSError:
            return 0
