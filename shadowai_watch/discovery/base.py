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
