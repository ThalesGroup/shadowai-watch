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

import errno
import fcntl
import json
import logging
import os
import stat
import threading
from pathlib import Path
from typing import Any, Callable

from shadowai_watch.audit.dedup import EventDeduplicator
from shadowai_watch.export.envelope import EnvelopeBuilder
from shadowai_watch.export.host_info import HostInfo
from shadowai_watch.models import AuditEvent

log = logging.getLogger(__name__)

DEFAULT_BACKUP_COUNT = 5


def open_append_nofollow(path: Path):
    """Open `path` for appending without following a symlink.

    The watcher often runs as root while the log lives in a user-writable
    directory; a plain open(path, "a") would follow a planted symlink and
    append to (or create) any file on the system. O_NOFOLLOW refuses a
    symlinked final component, O_NONBLOCK keeps a planted FIFO from blocking
    the open, and anything that is not a regular file is rejected. New files
    are created 0600.
    """
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as e:
        # Linux/macOS report a symlink under O_NOFOLLOW as ELOOP, FreeBSD as EMLINK.
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise OSError(
                e.errno, "refusing to open audit log through a symlink", str(path)
            ) from e
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(
                errno.EINVAL, "refusing to open audit log: not a regular file", str(path)
            )
        # Regular file: O_NONBLOCK has no effect, but clear it for tidiness.
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)
        return os.fdopen(fd, "a")
    except BaseException:
        os.close(fd)
        raise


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
        backup_count: int = DEFAULT_BACKUP_COUNT,
    ):
        self._log_file = log_file
        self._max_size = max_size
        self._backup_count = max(1, backup_count)
        self._dedup = EventDeduplicator(dedup_max)
        self._lock = threading.Lock()
        self._file = None
        self._event_count = 0
        self._on_write = on_write
        self._envelope_builder = envelope_builder or EnvelopeBuilder(HostInfo.collect())

    def open(self):
        self._log_file.parent.mkdir(parents=True, exist_ok=True)
        self._file = open_append_nofollow(self._log_file)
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
            self._file = None
            # audit.jsonl -> audit.jsonl.1 -> ... -> audit.jsonl.N (oldest
            # dropped). rename/unlink act on links themselves, never on
            # their targets.
            oldest = self._rotated_name(self._backup_count)
            try:
                os.unlink(oldest)
            except FileNotFoundError:
                pass
            for i in range(self._backup_count - 1, 0, -1):
                try:
                    os.replace(self._rotated_name(i), self._rotated_name(i + 1))
                except FileNotFoundError:
                    pass
            rotated = self._rotated_name(1)
            os.replace(self._log_file, rotated)
            self._file = open_append_nofollow(self._log_file)
            log.info("Rotated audit log to %s", rotated)

    def _rotated_name(self, index: int) -> Path:
        return self._log_file.with_name(f"{self._log_file.name}.{index}")

    def close(self):
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    @property
    def event_count(self) -> int:
        return self._event_count
