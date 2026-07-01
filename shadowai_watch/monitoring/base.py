from __future__ import annotations

from typing import Callable, Protocol

from shadowai_watch.models import ProcessInfo


class CommandMonitorBackend(Protocol):
    def start(self, on_command: Callable[[ProcessInfo, int], None]) -> None:
        """Start monitoring. Callback receives (child_process_info, agent_root_pid)."""
        ...

    def stop(self) -> None:
        ...

    def add_pid(self, pid: int, start_time: int) -> None:
        ...

    def remove_pid(self, pid: int) -> None:
        ...
