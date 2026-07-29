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
from typing import Callable

from shadowai_watch.models import ProcessInfo, AuditEvent, EventType
from shadowai_watch.monitoring.process_tree import ProcessTree

log = logging.getLogger(__name__)


class CommandMonitor:
    """Detects new child processes in a process tree — each new child is a 'command'."""

    def __init__(self, tree: ProcessTree):
        self._tree = tree

    def scan(self) -> tuple[list[AuditEvent], list[AuditEvent]]:
        """Scan for new commands and exited processes.
        Returns (command_events, exit_events).
        """
        new_procs, exited = self._tree.scan()
        root = self._tree.root

        command_events = []
        for proc in new_procs:
            event = AuditEvent(
                timestamp=AuditEvent.now(),
                event_type=EventType.COMMAND_EXECUTED,
                agent_pid=root.pid,
                agent_start_time=root.start_time,
                data={
                    "process_pid": proc.pid,
                    "process_ppid": proc.ppid,
                    "process_cmdline": proc.cmdline,
                    "process_exe": proc.exe_path,
                    "process_cwd": proc.cwd,
                },
            )
            command_events.append(event)
            log.debug(
                "Agent %d child: PID %d %s",
                root.pid, proc.pid, " ".join(proc.cmdline[:3]),
            )

        exit_events = []
        for pid, start_time in exited:
            if pid == root.pid and start_time == root.start_time:
                continue
            exit_events.append(
                AuditEvent(
                    timestamp=AuditEvent.now(),
                    event_type=EventType.AGENT_EXITED,
                    agent_pid=root.pid,
                    agent_start_time=root.start_time,
                    data={"exited_pid": pid, "exited_start_time": start_time},
                )
            )

        return command_events, exit_events
