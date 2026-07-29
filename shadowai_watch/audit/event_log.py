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
from typing import Any, Callable

from shadowai_watch.audit.dedup import EventDeduplicator
from shadowai_watch.export.envelope import EnvelopeBuilder
from shadowai_watch.export.host_info import HostInfo
from shadowai_watch.models import AuditEvent

log = logging.getLogger(__name__)


class EventLog:
    """Append-only event log.

    Each line is the same envelope JSON sent to the dashboard
    (see docs/DASHBOARD_PROTOCOL.md). The builder is shared with downstream
    sinks so `seq` is monotonic across both the file and the wire.
    """

    def __init__(
        self,
        log_file: Path,
        max_size: int = 100 * 1024 * 1024,
        dedup_max: int = 10_000,
        on_write: Callable[[dict[str, Any]], None] | None = None,
        envelope_builder: EnvelopeBuilder | None = None,
    ):
        self._log_file = log_file
        self._max_size = max_size
        self._dedup = EventDeduplicator(dedup_max)
        self._lock = threading.Lock()
        self._file = None
        self._event_count = 0
        self._on_write = on_write
        self._envelope_builder = envelope_builder or EnvelopeBuilder(HostInfo.collect())

    def open(self):
        self._log_file.parent.mkdir(parents=True, exist_ok=True)
        self._file = open(self._log_file, "a")
        log.info("Audit log: %s", self._log_file)

    def write(self, event: AuditEvent) -> bool:
        if self._dedup.is_duplicate(event):
            return False

        envelope = self._envelope_builder.wrap(event)
        line = json.dumps(envelope, default=str) + "\n"

        with self._lock:
            if self._file is None:
                self.open()
            self._maybe_rotate()
            self._file.write(line)
            self._file.flush()
            self._event_count += 1

        if self._on_write is not None:
            try:
                self._on_write(envelope)
            except Exception:
                log.warning("Export callback failed", exc_info=True)

        return True

    def _maybe_rotate(self):
        try:
            size = os.fstat(self._file.fileno()).st_size
        except OSError:
            return
        if size >= self._max_size:
            self._file.close()
            rotated = self._log_file.with_suffix(
                f".{self._log_file.suffix}.1"
            )
            # Simple single-file rotation
            if rotated.exists():
                rotated.unlink()
            self._log_file.rename(rotated)
            self._file = open(self._log_file, "a")
            log.info("Rotated audit log to %s", rotated)

    def close(self):
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    @property
    def event_count(self) -> int:
        return self._event_count
