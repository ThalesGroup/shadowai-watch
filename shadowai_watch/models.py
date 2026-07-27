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
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class EventType(str, Enum):
    AGENT_DISCOVERED = "agent_discovered"
    COMMAND_EXECUTED = "command_executed"
    FILE_MODIFIED = "file_modified"
    FILE_ACCESSED = "file_accessed"
    NETWORK_CONNECTION = "network_connection"
    AGENT_EXITED = "agent_exited"


@dataclass
class ProcessInfo:
    pid: int
    ppid: int
    uid: int
    comm: str
    cmdline: list[str]
    exe_path: str
    cwd: str
    start_time: int  # /proc/[pid]/stat field 22, clock ticks since boot

    @property
    def identity(self) -> tuple[int, int]:
        return (self.pid, self.start_time)


@dataclass
class ConnectionInfo:
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    inode: int
    uid: int
    state: str


@dataclass
class TrackedAgent:
    root: ProcessInfo
    provider: str
    domain: str
    runtime: str = "remote"  # "remote" or "local"
    discovered_at: float = field(default_factory=time.time)
    tree_pids: set[tuple[int, int]] = field(default_factory=set)

    @property
    def identity(self) -> tuple[int, int]:
        return self.root.identity

    def __post_init__(self):
        self.tree_pids.add(self.root.identity)


@dataclass
class AuditEvent:
    timestamp: str
    event_type: EventType
    agent_pid: int
    agent_start_time: int
    data: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        d = {
            "timestamp": self.timestamp,
            "event_type": self.event_type.value,
            "agent_pid": self.agent_pid,
            "agent_start_time": self.agent_start_time,
        }
        d.update(self.data)
        return json.dumps(d, default=str)

    @staticmethod
    def now() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
