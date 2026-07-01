from __future__ import annotations

import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class HostInfo:
    host_id: str
    boot_id: str
    hostname: str

    @staticmethod
    def collect() -> HostInfo:
        return HostInfo(
            host_id=_read_stripped("/etc/machine-id"),
            boot_id=_read_stripped("/proc/sys/kernel/random/boot_id"),
            hostname=socket.gethostname(),
        )


def _read_stripped(path: str) -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return "unknown"
