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

import ctypes
import ctypes.util
import errno
import logging
import os
import struct
from dataclasses import dataclass

log = logging.getLogger(__name__)

# inotify event masks (from linux/inotify.h)
IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_CLOSE_NOWRITE = 0x00000010
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_ISDIR = 0x40000000

# Flags for inotify_init1
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000

WATCH_MASK = IN_CREATE | IN_DELETE | IN_MODIFY | IN_MOVED_FROM | IN_MOVED_TO | IN_CLOSE_WRITE

EVENT_HEADER_SIZE = struct.calcsize("iIII")  # 16 bytes: wd, mask, cookie, len

MASK_NAMES = {
    IN_ACCESS: "access",
    IN_MODIFY: "modify",
    IN_ATTRIB: "attrib",
    IN_CLOSE_WRITE: "close_write",
    IN_MOVED_FROM: "moved_from",
    IN_MOVED_TO: "moved_to",
    IN_CREATE: "create",
    IN_DELETE: "delete",
    IN_DELETE_SELF: "delete_self",
    IN_MOVE_SELF: "move_self",
}


def mask_to_operation(mask: int) -> str:
    for flag, name in MASK_NAMES.items():
        if mask & flag:
            return name
    return f"unknown(0x{mask:x})"


@dataclass
class InotifyEvent:
    wd: int
    mask: int
    cookie: int
    name: str
    path: str
    operation: str


class InotifyWatcher:
    """Pure ctypes inotify wrapper for file monitoring."""

    def __init__(self, max_watches: int | None = None):
        libc_name = ctypes.util.find_library("c")
        if libc_name is None:
            raise RuntimeError("Cannot find libc")
        self._libc = ctypes.CDLL(libc_name, use_errno=True)

        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint32,
        ]
        self._libc.inotify_add_watch.restype = ctypes.c_int
        self._libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self._libc.inotify_rm_watch.restype = ctypes.c_int

        self._fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self._fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))

        self._wd_to_path: dict[int, str] = {}
        self._path_to_wd: dict[str, int] = {}
        self._max_watches = max_watches or self._read_max_watches()

    def _read_max_watches(self) -> int:
        try:
            with open("/proc/sys/fs/inotify/max_user_watches") as f:
                return int(f.read().strip())
        except (FileNotFoundError, PermissionError, ValueError):
            return 8192

    @property
    def watch_count(self) -> int:
        return len(self._wd_to_path)

    def add_watch(self, path: str, mask: int = WATCH_MASK) -> int | None:
        if path in self._path_to_wd:
            return self._path_to_wd[path]

        if self.watch_count >= int(self._max_watches * 0.8):
            log.warning("Near inotify watch limit (%d/%d), skipping %s",
                        self.watch_count, self._max_watches, path)
            return None

        wd = self._libc.inotify_add_watch(self._fd, path.encode("utf-8"), mask)
        if wd < 0:
            err = ctypes.get_errno()
            if err == errno.ENOSPC:
                log.warning("inotify watch limit reached, cannot watch %s", path)
            elif err == errno.ENOENT:
                log.debug("Path does not exist: %s", path)
            elif err == errno.EACCES:
                log.debug("Permission denied: %s", path)
            else:
                log.debug("inotify_add_watch failed for %s: %s", path, os.strerror(err))
            return None

        self._wd_to_path[wd] = path
        self._path_to_wd[path] = wd
        log.debug("Watching: %s (wd=%d)", path, wd)
        return wd

    def add_watch_recursive(self, path: str, max_depth: int = 3, mask: int = WATCH_MASK) -> int:
        count = 0
        self._add_recursive(path, mask, max_depth, 0, count_ref := [0])
        return count_ref[0]

    def _add_recursive(self, path: str, mask: int, max_depth: int, depth: int, count_ref: list[int]):
        if depth > max_depth:
            return
        wd = self.add_watch(path, mask)
        if wd is not None:
            count_ref[0] += 1
        try:
            for entry in os.scandir(path):
                if entry.is_dir(follow_symlinks=False):
                    if entry.name.startswith("."):
                        continue
                    self._add_recursive(entry.path, mask, max_depth, depth + 1, count_ref)
        except (PermissionError, FileNotFoundError, OSError):
            pass

    def remove_watch(self, path: str):
        wd = self._path_to_wd.pop(path, None)
        if wd is not None:
            self._libc.inotify_rm_watch(self._fd, wd)
            self._wd_to_path.pop(wd, None)

    def read_events(self) -> list[InotifyEvent]:
        events = []
        try:
            buf = os.read(self._fd, 65536)
        except BlockingIOError:
            return events
        except OSError:
            return events

        offset = 0
        while offset + EVENT_HEADER_SIZE <= len(buf):
            wd, mask, cookie, name_len = struct.unpack_from("iIII", buf, offset)
            offset += EVENT_HEADER_SIZE

            if offset + name_len > len(buf):
                break

            name_bytes = buf[offset : offset + name_len]
            offset += name_len
            name = name_bytes.rstrip(b"\x00").decode("utf-8", errors="replace")
            watched_dir = self._wd_to_path.get(wd, "<unknown>")
            full_path = os.path.join(watched_dir, name) if name else watched_dir

            # Auto-watch new directories
            if mask & IN_CREATE and mask & IN_ISDIR:
                self.add_watch(full_path)

            events.append(
                InotifyEvent(
                    wd=wd,
                    mask=mask,
                    cookie=cookie,
                    name=name,
                    path=full_path,
                    operation=mask_to_operation(mask),
                )
            )

        return events

    def close(self):
        if self._fd >= 0:
            # Remove all watches first
            for wd in list(self._wd_to_path.keys()):
                self._libc.inotify_rm_watch(self._fd, wd)
            self._wd_to_path.clear()
            self._path_to_wd.clear()
            os.close(self._fd)
            self._fd = -1

    def __del__(self):
        self.close()
