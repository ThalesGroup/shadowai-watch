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

"""CO-RE eBPF filesystem monitoring for tracked agent trees.

Emits an event on every openat/openat2/unlinkat/renameat/renameat2/mkdirat
whose calling PID is in the shared ``tracked_pids`` BPF map. openat is
classified as a write (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND) or a
read based on the flags. Path noise from Python's import machinery and other
high-frequency stdlib chatter is filtered in user space.

This probe covers reads and writes anywhere on the filesystem, not just under
the agent's CWD subtree — inotify only sees a bounded subtree.

Backed by the prebuilt ``file.bpf.o`` loaded via libbpf (CO-RE); no on-host
compiler, kernel headers, or BCC are needed. See ``bpf/build.sh``.
"""

from __future__ import annotations

import logging
import posixpath
import re
import struct
import threading
from typing import Callable

from shadowai_watch.util import libbpf_loader

log = logging.getLogger(__name__)

# Flags from <fcntl.h>. Kernel uses these bits identically on x86_64/aarch64.
O_WRONLY = 0o1
O_RDWR = 0o2
O_CREAT = 0o100
O_TRUNC = 0o1000
O_APPEND = 0o2000

# When any of these bits is set, treat the open() as a write.
WRITE_FLAG_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND

OP_OPEN_READ = "open_read"
OP_OPEN_WRITE = "open_write"
OP_UNLINK = "unlink"
OP_RENAME = "rename"
OP_MKDIR = "mkdir"
OP_RMDIR = "rmdir"

_OBJ = "file"
_PROGS = [
    "handle_openat",
    "handle_openat2",
    "handle_unlinkat",
    "handle_renameat2",
    "handle_renameat",
    "handle_mkdirat",
    "handle_fork",  # in-kernel fork tracking (closes the fork->file-access race)
]
# In-kernel cleanup of exited processes (B4). Optional so an object built
# before handle_exit existed still loads; the map then only shrinks via the
# orchestrator's userspace pruning.
_OPTIONAL_PROGS = ("handle_exit",)
_MAP_TRACKED = "tracked_pids"
_MAP_EVENTS = "events"

# struct file_event_t { u32 pid, uid, op; s32 flags; char filename[256]; }
# See file.bpf.c. 4*4 header bytes + 256 filename bytes.
_HEADER_FMT = "=IIIi"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)
_FILENAME_LEN = 256
_EVENT_SIZE = _HEADER_SIZE + _FILENAME_LEN


# Paths whose reads are pure noise for an audit trail. Python's importlib
# alone opens hundreds of these per process. We filter in user space rather
# than in BPF because the strings are cheap to check here and the BPF
# verifier rejects unbounded string comparisons.
#
# These are exact runtime/system directories, matched against the
# *normalised* path. Broad prefixes ("/opt/") and bare suffixes (".so") were
# a blind spot: /opt/../home/u/.aws/credentials or a file named secret.so
# went unlogged.
_NOISE_PREFIXES = (
    "/usr/lib/python",
    "/usr/local/lib/python",
    "/usr/lib/x86_64-linux-gnu/",
    "/usr/lib/aarch64-linux-gnu/",
    "/lib/x86_64-linux-gnu/",
    "/lib/aarch64-linux-gnu/",
    "/usr/lib/locale/",
    "/usr/share/locale/",
    "/usr/share/zoneinfo/",
    "/etc/ld.so.",
    # Browser install trees (pak/locale/ICU/.so files on every launch).
    "/opt/google/chrome/",
    "/opt/microsoft/msedge/",
    # Conda and /opt-installed Pythons' stdlib/site-packages.
    "/opt/conda/lib/",
    "/opt/conda/pkgs/",
    "/proc/",
    "/sys/",
    "/dev/urandom",
    "/dev/null",
    "/dev/tty",
    "/dev/pts/",
)
_NOISE_RE = re.compile(r"^/opt/[^/]+/lib/python3(?:\.\d+)?/")

_NOISE_SUFFIXES = (
    ".pyc",
    "__pycache__",
)

# Shared libraries are noise only inside library/package directories, not
# anywhere (a bare ".so" suffix let any file named *.so through).
_SHLIB_RE = re.compile(r"\.so(?:\.\d+)*$")
_SHLIB_DIR_RE = re.compile(
    r"^/(?:usr/(?:local/)?)?lib(?:32|64)?/|/(?:site|dist)-packages/"
)

# /proc entries that are never noise: another process's environment (tokens
# and API keys), memory and mappings, and the root/cwd symlinks, through
# which /proc/self/root/home/u/.ssh/... reaches any file on the system.
_PROC_SENSITIVE_RE = re.compile(
    r"^/proc/(?:\d+|self|thread-self)(?:/task/\d+)?/"
    r"(?:(?:environ|mem|maps)$|(?:root|cwd)/)"
)

# file.bpf.c copies at most 255 bytes of the path (char filename[256]). A
# path that long may be truncated, and its tail (what normalises it away from
# a noise prefix) lost, so it is never treated as noise.
_TRUNCATED_LEN = _FILENAME_LEN - 1


def _is_noise(path: str, op: str) -> bool:
    """Heuristic: drop read-only opens of stdlib/system files.

    Writes are never dropped — every mutation is worth logging. This filter
    only applies to `open_read`. The path is normalised first ("..", "//",
    "/./") so traversal through a noise directory cannot hide a read; the
    event itself still carries the raw path.
    """
    if op != OP_OPEN_READ:
        return False
    if len(path.encode("utf-8", errors="replace")) >= _TRUNCATED_LEN:
        return False
    norm = posixpath.normpath(path) if path.startswith("/") else path
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if _PROC_SENSITIVE_RE.match(norm):
        return False
    if norm.startswith(_NOISE_PREFIXES) or _NOISE_RE.match(norm):
        return True
    if _SHLIB_RE.search(norm) and _SHLIB_DIR_RE.search(norm):
        return True
    for suffix in _NOISE_SUFFIXES:
        if norm.endswith(suffix):
            return True
    return False


def classify_open(flags: int) -> str:
    return OP_OPEN_WRITE if flags & WRITE_FLAG_MASK else OP_OPEN_READ


# op code (from file.bpf.c) -> operation name. OP_OPEN (1) is resolved via
# classify_open() using the flags field.
_OP_TO_NAME = {
    1: None,  # OP_OPEN
    2: OP_UNLINK,
    3: OP_RENAME,
    4: OP_MKDIR,
    5: OP_RMDIR,
}


class EbpfFileProbe:
    """eBPF-based file monitoring via syscalls:sys_enter_openat and friends.

    Each probe object owns its own ``tracked_pids`` map. Callers keep that map
    populated (via ``add_pid``/``remove_pid``) as agents come and go; the
    orchestrator propagates new tree children across the execve/file/connect
    probes.
    """

    def __init__(self):
        self._obj: libbpf_loader.BpfObject | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._callback: Callable[[int, str, str, int], None] | None = None

    def is_available(self) -> bool:
        reason = libbpf_loader.try_load(_OBJ, _PROGS, _OPTIONAL_PROGS)
        if reason is not None:
            log.debug("EbpfFileProbe unavailable: %s", reason)
            return False
        return True

    def start(self, on_event: Callable[[int, str, str, int], None]) -> None:
        """Start the probe. `on_event(pid, path, operation, uid)` fires per event."""
        self._callback = on_event

        obj = libbpf_loader.BpfObject(_OBJ)
        obj.open()
        obj.load()
        obj.attach_all(_PROGS, _OPTIONAL_PROGS)
        obj.open_ringbuf(_MAP_EVENTS, self._handle_sample)
        self._obj = obj

        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="ebpf-file"
        )
        self._thread.start()
        log.info("eBPF file probe started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._obj:
            self._obj.close()
            self._obj = None

    def add_pid(self, pid: int) -> None:
        if self._obj is None:
            return
        self._obj.map_update_u32_u8(_MAP_TRACKED, pid, 1)

    def remove_pid(self, pid: int) -> None:
        if self._obj is None:
            return
        self._obj.map_delete_u32(_MAP_TRACKED, pid)

    def _poll_loop(self):
        while not self._stop.is_set():
            try:
                rc = self._obj.poll(100)
                if rc < 0:
                    log.error("eBPF file poll error rc=%d", rc)
                    break
            except Exception as e:
                log.error("eBPF file poll error: %s", e)
                break

    def _handle_sample(self, data: bytes):
        if len(data) < _HEADER_SIZE:
            return
        pid, uid, op, flags = struct.unpack_from(_HEADER_FMT, data, 0)
        raw_name = data[_HEADER_SIZE:_EVENT_SIZE]
        path = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

        if op == 1:
            operation = classify_open(flags)
        else:
            operation = _OP_TO_NAME.get(op)
            if operation is None:
                return
        if _is_noise(path, operation):
            return
        if self._callback:
            self._callback(pid, path, operation, uid)
