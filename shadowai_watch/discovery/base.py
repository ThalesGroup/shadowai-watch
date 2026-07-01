from __future__ import annotations

from typing import Callable, Protocol

from shadowai_watch.models import ProcessInfo


class DiscoveryBackend(Protocol):
    def start(self, on_agent_found: Callable[[ProcessInfo, str, str], None]) -> None:
        """Start discovery. Callback receives (process_info, provider_name, domain)."""
        ...

    def stop(self) -> None:
        ...

    def scan_once(self) -> list[tuple[ProcessInfo, str, str]]:
        """Single scan pass. Returns list of (process_info, provider, domain)."""
        ...

    def is_available(self) -> bool:
        ...
