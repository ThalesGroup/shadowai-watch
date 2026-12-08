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

"""CO-RE eBPF command monitoring via sched_process_exec / sched_process_fork.

Loads the prebuilt ``execve.bpf.o`` (compiled once at build time — see
``bpf/build.sh``) through libbpf, which relocates it against the running
kernel's BTF at load time. No on-host compiler, kernel headers, or BCC are
needed; this is what replaces the old runtime-compiled BCC backend.

The public interface (``is_available``/``start``/``stop``/``add_pid``/
``remove_pid`` + callbacks) is unchanged, so the orchestrator is unaffected.
"""

from __future__ import annotations

import logging
import struct
import threading
from typing import Callable

from shadowai_watch.models import ProcessInfo
from shadowai_watch.util import libbpf_loader
from shadowai_watch.util.proc_helpers import read_process_info

log = logging.getLogger(__name__)

_OBJ = "execve"
_PROGS = ["handle_exec", "handle_fork"]
# Optional so an object built before handle_exit existed still loads (B4).
_OPTIONAL_PROGS = ("handle_exit",)
_MAP_TRACKED = "tracked_pids"
_MAP_EVENTS = "events"

# struct exec_event_t { u32 type, pid, ppid, uid, child_pid; } — see execve.bpf.c
_EVENT_FMT = "=IIIII"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)
_EVT_EXEC = 0
_EVT_FORK = 1
_EVT_EXIT = 2


class EbpfExecveProbe:
    """eBPF-based command monitoring via sched_process_exec and sched_process_fork."""

    def __init__(self):
        self._obj: libbpf_loader.BpfObject | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._exec_callback: Callable[[ProcessInfo, int], None] | None = None
        self._fork_callback: Callable[[int, int], None] | None = None
        self._exit_callback: Callable[[int], None] | None = None

    def is_available(self) -> bool:
        """Prove the prebuilt object loads and attaches on this kernel.

        A real load is the only honest check: it exercises CO-RE relocation and
        the verifier, which is exactly where a kernel/toolchain mismatch would
        surface. Requires root/CAP_BPF.
        """
        reason = libbpf_loader.try_load(_OBJ, _PROGS, _OPTIONAL_PROGS)
        if reason is not None:
            log.debug("EbpfExecveProbe unavailable: %s", reason)
            return False
        return True

    def start(
        self,
        on_exec: Callable[[ProcessInfo, int], None],
        on_fork: Callable[[int, int], None] | None = None,
        on_exit: Callable[[int], None] | None = None,
    ) -> None:
        """`on_exit(pid)` fires when a tracked process (whole thread group)
        exits; only with an object that has handle_exit."""
        self._exec_callback = on_exec
        self._fork_callback = on_fork
        self._exit_callback = on_exit

        obj = libbpf_loader.BpfObject(_OBJ)
        obj.open()
        obj.load()
        obj.attach_all(_PROGS, _OPTIONAL_PROGS)
        obj.open_ringbuf(_MAP_EVENTS, self._handle_sample)
        self._obj = obj

        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="ebpf-execve"
        )
        self._thread.start()
        log.info("eBPF execve probe started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._obj:
            self._obj.close()
            self._obj = None

    def add_pid(self, pid: int, start_time: int = 0) -> None:
        if self._obj is None:
            return
        self._obj.map_update_u32_u8(_MAP_TRACKED, pid, 1)
        log.debug("eBPF: tracking PID %d", pid)

    def remove_pid(self, pid: int) -> None:
        if self._obj is None:
            return
        self._obj.map_delete_u32(_MAP_TRACKED, pid)

    def _poll_loop(self):
        while not self._stop.is_set():
            try:
                rc = self._obj.poll(100)
                if rc < 0:
                    log.error("eBPF execve poll error rc=%d", rc)
                    break
            except Exception as e:
                log.error("eBPF execve poll error: %s", e)
                break

    def _handle_sample(self, data: bytes):
        if len(data) < _EVENT_SIZE:
            return
        etype, pid, ppid, _uid, child_pid = struct.unpack_from(_EVENT_FMT, data, 0)
        if etype == _EVT_EXEC:
            proc_info = read_process_info(pid)
            if proc_info and self._exec_callback:
                self._exec_callback(proc_info, ppid)
        elif etype == _EVT_FORK:
            if self._fork_callback:
                self._fork_callback(pid, child_pid)
        elif etype == _EVT_EXIT:
            if self._exit_callback:
                self._exit_callback(pid)
