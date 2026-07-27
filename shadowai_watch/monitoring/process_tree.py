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

import logging
import os

from shadowai_watch.models import ProcessInfo
from shadowai_watch.util.proc_helpers import read_process_info, read_ppid

log = logging.getLogger(__name__)

_PROC_ERRORS = (FileNotFoundError, ProcessLookupError, PermissionError, OSError)


class ProcessTree:
    """Tracks a process and all its descendants."""

    def __init__(self, root: ProcessInfo):
        self._root = root
        self._current: dict[tuple[int, int], ProcessInfo] = {root.identity: root}
        self._previous_keys: set[tuple[int, int]] = {root.identity}

    @property
    def root(self) -> ProcessInfo:
        return self._root

    @property
    def pids(self) -> set[int]:
        return {pid for pid, _ in self._current}

    @property
    def identities(self) -> set[tuple[int, int]]:
        return set(self._current.keys())

    def contains_pid(self, pid: int) -> bool:
        return pid in self.pids

    def get_process(self, pid: int) -> ProcessInfo | None:
        for (p, _), info in self._current.items():
            if p == pid:
                return info
        return None

    def is_root_alive(self) -> bool:
        try:
            os.kill(self._root.pid, 0)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    def snapshot_pids(self) -> set[int]:
        """PIDs of the root and every descendant alive right now.

        Read-only: builds the tree without advancing scan state, so a
        subsequent scan() still reports these processes as newly-seen. Used to
        enroll a pre-existing subtree into the eBPF probe maps at discovery
        without suppressing its command_executed events.
        """
        return {pid for pid, _ in self._build_tree()}

    def scan(self) -> tuple[list[ProcessInfo], list[tuple[int, int]]]:
        """Scan for tree changes. Returns (new_processes, exited_identities)."""
        new_tree = self._build_tree()

        new_keys = set(new_tree.keys())
        old_keys = self._previous_keys

        added = new_keys - old_keys
        removed = old_keys - new_keys

        new_processes = [new_tree[k] for k in added if k != self._root.identity]
        exited = list(removed)

        self._current = new_tree
        self._previous_keys = new_keys

        return new_processes, exited

    def _build_tree(self) -> dict[tuple[int, int], ProcessInfo]:
        tree: dict[tuple[int, int], ProcessInfo] = {}

        root_info = read_process_info(self._root.pid)
        if root_info is None or root_info.start_time != self._root.start_time:
            return tree

        tree[root_info.identity] = root_info
        frontier = [root_info.pid]

        while frontier:
            pid = frontier.pop()
            children = self._get_children(pid)
            for cpid in children:
                if any(p == cpid for p, _ in tree):
                    continue
                cinfo = read_process_info(cpid)
                if cinfo is not None and cinfo.ppid == pid:
                    tree[cinfo.identity] = cinfo
                    frontier.append(cpid)

        return tree

    def _get_children(self, pid: int) -> list[int]:
        # Read the children list of EVERY thread, not just the main thread.
        # A multithreaded process (e.g. Chrome) forks child processes from a
        # worker thread, so those children appear under
        # /proc/<pid>/task/<tid>/children — never under the main thread's list.
        # Reading only task/<pid>/children silently misses the entire renderer
        # subtree.
        children: list[int] = []
        seen: set[int] = set()
        found_any_list = False
        try:
            tids = os.listdir(f"/proc/{pid}/task")
        except _PROC_ERRORS:
            tids = []
        for tid in tids:
            try:
                with open(f"/proc/{pid}/task/{tid}/children") as f:
                    content = f.read().strip()
                found_any_list = True
                for p in content.split():
                    cp = int(p)
                    if cp not in seen:
                        seen.add(cp)
                        children.append(cp)
            except _PROC_ERRORS:
                continue
        # If the children file is unavailable (no CONFIG_PROC_CHILDREN), fall
        # back to a full /proc ppid scan.
        if not found_any_list:
            return self._find_children_by_ppid_scan(pid)
        return children

    def _find_children_by_ppid_scan(self, parent_pid: int) -> list[int]:
        children = []
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                ppid = read_ppid(int(entry))
                if ppid == parent_pid:
                    children.append(int(entry))
        except _PROC_ERRORS:
            pass
        return children
