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

import os
from pathlib import Path

from shadowai_watch.models import ProcessInfo

_PROC_ERRORS = (FileNotFoundError, ProcessLookupError, PermissionError, OSError)


def read_cmdline(pid: int) -> list[str] | None:
    try:
        data = Path(f"/proc/{pid}/cmdline").read_bytes()
        if not data:
            return None
        return data.rstrip(b"\x00").decode("utf-8", errors="replace").split("\x00")
    except _PROC_ERRORS:
        return None


def read_comm(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/comm").read_text().strip()
    except _PROC_ERRORS:
        return None


def read_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except _PROC_ERRORS:
        return ""


def read_cwd(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/cwd")
    except _PROC_ERRORS:
        return ""


def read_status_field(pid: int, field_name: str) -> str | None:
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith(field_name + ":"):
                    return line.split(":", 1)[1].strip()
    except _PROC_ERRORS:
        pass
    return None


def read_ppid(pid: int) -> int | None:
    val = read_status_field(pid, "PPid")
    return int(val) if val is not None else None


def read_uid(pid: int) -> int:
    val = read_status_field(pid, "Uid")
    if val is not None:
        return int(val.split()[0])
    return -1


def read_start_time(pid: int) -> int:
    """Read start_time from /proc/[pid]/stat field 22 (0-indexed 21)."""
    try:
        data = Path(f"/proc/{pid}/stat").read_text()
        # comm field may contain spaces/parens, so find last ')' first
        close_paren = data.rfind(")")
        if close_paren == -1:
            return 0
        fields_after_comm = data[close_paren + 2 :].split()
        # field index 0 after ')' is state (index 2 overall)
        # start_time is index 19 after ')' (index 21 overall, field 22 in 1-based)
        if len(fields_after_comm) > 19:
            return int(fields_after_comm[19])
    except _PROC_ERRORS:
        pass
    return 0


def read_process_info(pid: int) -> ProcessInfo | None:
    cmdline = read_cmdline(pid)
    if cmdline is None:
        return None

    ppid = read_ppid(pid)
    if ppid is None:
        return None

    return ProcessInfo(
        pid=pid,
        ppid=ppid,
        uid=read_uid(pid),
        comm=read_comm(pid) or "",
        cmdline=cmdline,
        exe_path=read_exe(pid),
        cwd=read_cwd(pid),
        start_time=read_start_time(pid),
    )


def find_pid_by_inode(target_inode: int, candidate_pids: list[int] | None = None) -> int | None:
    """Find which PID owns a socket with the given inode."""
    socket_pattern = f"socket:[{target_inode}]"

    if candidate_pids is None:
        candidate_pids = []
        try:
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    candidate_pids.append(int(entry))
        except _PROC_ERRORS:
            return None

    for pid in candidate_pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd_entry in os.listdir(fd_dir):
                try:
                    link = os.readlink(f"{fd_dir}/{fd_entry}")
                    if link == socket_pattern:
                        return pid
                except _PROC_ERRORS:
                    continue
        except _PROC_ERRORS:
            continue

    return None


def find_all_pids_by_inodes(
    target_inodes: set[int], candidate_pids: list[int] | None = None
) -> dict[int, int]:
    """Map multiple inodes to PIDs in a single pass. Returns {inode: pid}."""
    if not target_inodes:
        return {}

    if candidate_pids is None:
        candidate_pids = []
        try:
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    candidate_pids.append(int(entry))
        except _PROC_ERRORS:
            return {}

    result: dict[int, int] = {}
    remaining = set(target_inodes)

    for pid in candidate_pids:
        if not remaining:
            break
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd_entry in os.listdir(fd_dir):
                try:
                    link = os.readlink(f"{fd_dir}/{fd_entry}")
                    if link.startswith("socket:["):
                        inode = int(link[8:-1])
                        if inode in remaining:
                            result[inode] = pid
                            remaining.discard(inode)
                            if not remaining:
                                return result
                except _PROC_ERRORS:
                    continue
        except _PROC_ERRORS:
            continue

    return result


def walk_to_root_agent(pid: int, max_depth: int = 20) -> int:
    """Walk up the process tree to find the root agent process.

    Stops at the first process whose parent is a shell (bash, zsh, sh, fish),
    init (pid 1), or a terminal emulator — that process is the agent root.
    """
    shell_comms = {"bash", "zsh", "sh", "fish", "dash", "csh", "tcsh"}
    skip_comms = {"sudo", "env", "strace", "ltrace"}
    current = pid
    seen = set()

    for _ in range(max_depth):
        if current in seen or current <= 1:
            return pid
        seen.add(current)

        ppid = read_ppid(current)
        if ppid is None or ppid <= 1:
            return current

        parent_comm = read_comm(ppid)
        if parent_comm is None:
            return current

        if parent_comm in shell_comms:
            return current

        if parent_comm in skip_comms:
            current = ppid
            continue

        current = ppid

    return pid
