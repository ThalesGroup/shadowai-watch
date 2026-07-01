from __future__ import annotations

import ctypes
import logging
import threading
from typing import Callable

from shadowai_watch.models import ProcessInfo
from shadowai_watch.util.proc_helpers import read_process_info

log = logging.getLogger(__name__)

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct exec_event_t {
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[64];
    char filename[256];
};

struct fork_event_t {
    u32 parent_pid;
    u32 child_pid;
};

BPF_HASH(tracked_pids, u32, u8);
BPF_PERF_OUTPUT(exec_events);
BPF_PERF_OUTPUT(fork_events);

TRACEPOINT_PROBE(sched, sched_process_exec) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u8 *is_tracked = tracked_pids.lookup(&pid);
    if (is_tracked == NULL) return 0;

    struct exec_event_t event = {};
    event.pid = pid;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    bpf_probe_read_kernel(&event.ppid, sizeof(event.ppid),
                          &task->real_parent->tgid);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read_kernel_str(&event.filename, sizeof(event.filename),
                              args->filename);

    exec_events.perf_submit(args, &event, sizeof(event));
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_fork) {
    u32 parent_pid = args->parent_pid;
    u8 *is_tracked = tracked_pids.lookup(&parent_pid);
    if (is_tracked == NULL) return 0;

    u32 child_pid = args->child_pid;
    u8 val = 1;
    tracked_pids.update(&child_pid, &val);

    struct fork_event_t event = {};
    event.parent_pid = parent_pid;
    event.child_pid = child_pid;
    fork_events.perf_submit(args, &event, sizeof(event));
    return 0;
}
"""


class EbpfExecveProbe:
    """eBPF-based command monitoring via sched_process_exec and sched_process_fork."""

    def __init__(self):
        self._bpf = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._exec_callback: Callable[[ProcessInfo, int], None] | None = None
        self._fork_callback: Callable[[int, int], None] | None = None

    def is_available(self) -> bool:
        try:
            from bcc import BPF
            return True
        except ImportError:
            return False

    def start(
        self,
        on_exec: Callable[[ProcessInfo, int], None],
        on_fork: Callable[[int, int], None] | None = None,
    ) -> None:
        from bcc import BPF

        self._exec_callback = on_exec
        self._fork_callback = on_fork
        self._bpf = BPF(text=BPF_PROGRAM)
        self._bpf["exec_events"].open_perf_buffer(self._handle_exec)
        self._bpf["fork_events"].open_perf_buffer(self._handle_fork)

        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        log.info("eBPF execve probe started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._bpf:
            self._bpf.cleanup()
            self._bpf = None

    def add_pid(self, pid: int, start_time: int = 0) -> None:
        if self._bpf is None:
            return
        key = ctypes.c_uint32(pid)
        val = ctypes.c_uint8(1)
        self._bpf["tracked_pids"][key] = val
        log.debug("eBPF: tracking PID %d", pid)

    def remove_pid(self, pid: int) -> None:
        if self._bpf is None:
            return
        key = ctypes.c_uint32(pid)
        try:
            del self._bpf["tracked_pids"][key]
        except KeyError:
            pass

    def _poll_loop(self):
        while not self._stop.is_set():
            try:
                self._bpf.perf_buffer_poll(timeout=100)
            except Exception as e:
                log.error("eBPF execve poll error: %s", e)
                break

    def _handle_exec(self, cpu, data, size):
        event = self._bpf["exec_events"].event(data)
        proc_info = read_process_info(event.pid)
        if proc_info and self._exec_callback:
            self._exec_callback(proc_info, event.ppid)

    def _handle_fork(self, cpu, data, size):
        event = self._bpf["fork_events"].event(data)
        if self._fork_callback:
            self._fork_callback(event.parent_pid, event.child_pid)
