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
import socket
import threading
import time

log = logging.getLogger(__name__)


class DnsResolver:
    def __init__(self, provider_domains: dict[str, list[str]], refresh_interval: float = 60.0):
        self._provider_domains = provider_domains
        self._refresh_interval = refresh_interval
        self._ip_to_provider: dict[str, tuple[str, str]] = {}  # ip -> (provider, domain)
        self._lock = threading.Lock()
        self._last_refresh: float = 0.0

    def resolve_all(self):
        new_map: dict[str, tuple[str, str]] = {}
        for provider, domains in self._provider_domains.items():
            for domain in domains:
                try:
                    results = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
                    for family, _, _, _, sockaddr in results:
                        ip = sockaddr[0]
                        new_map[ip] = (provider, domain)
                except (socket.gaierror, OSError) as e:
                    log.debug("DNS resolution failed for %s: %s", domain, e)

        with self._lock:
            self._ip_to_provider = new_map
            self._last_refresh = time.monotonic()

        log.info("DNS resolved %d IPs across %d providers", len(new_map), len(self._provider_domains))

    def maybe_refresh(self):
        if time.monotonic() - self._last_refresh >= self._refresh_interval:
            self.resolve_all()

    def lookup(self, ip: str) -> tuple[str, str] | None:
        with self._lock:
            return self._ip_to_provider.get(ip)

    def get_known_ips(self) -> set[str]:
        with self._lock:
            return set(self._ip_to_provider.keys())

    def get_ips_by_provider(self) -> dict[str, list[str]]:
        with self._lock:
            result: dict[str, list[str]] = {}
            for ip, (provider, _domain) in self._ip_to_provider.items():
                result.setdefault(provider, []).append(ip)
            return result

    @property
    def ip_count(self) -> int:
        with self._lock:
            return len(self._ip_to_provider)
