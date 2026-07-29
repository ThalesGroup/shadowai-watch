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
