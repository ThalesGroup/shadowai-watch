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

"""User-managed catalog of AI vendors.

Two lists, each a JSONL file in `~/.shadowai_watch/`:

- `known_vendors.jsonl` — AI vendors we monitor for. Connections to these
  vendors produce `AGENT_DISCOVERED` events. Seeded on first run from the
  built-in defaults in config.py (the 16 baked-in provider domains).
- `ignored_vendors.jsonl` — AI vendors to suppress: connections matching
  any pattern here are silently dropped before reporting. Empty by default.

Everything not in either list is unmaintained: the discovery backends do
not emit events for those connections.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import tempfile
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

log = logging.getLogger(__name__)

# T3: an ignore pattern matching at least this share of the known AI-vendor
# domains is "broad". One "*" line would otherwise silently blind every
# discovery backend, so broad patterns are not applied unless the operator
# passes --allow-broad-ignore.
BROAD_IGNORE_FRACTION = 0.5


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class KnownVendor:
    name: str
    domain_pattern: str | None = None
    cmdline_pattern: str | None = None
    local: bool = False
    loopback_ports: tuple[int, ...] = ()
    added_at: str = field(default_factory=_now_iso)

    def __post_init__(self):
        # JSONL round-trips tuples as lists; normalize back to tuple.
        if not isinstance(self.loopback_ports, tuple):
            self.loopback_ports = tuple(self.loopback_ports)
        # Local vendors have no DNS surface; remote vendors need a domain.
        if self.local and not self.loopback_ports:
            raise ValueError(
                f"local vendor {self.name!r} must set loopback_ports"
            )
        if not self.local and self.domain_pattern is None:
            raise ValueError(
                f"remote vendor {self.name!r} must set domain_pattern"
            )

    def matches(self, domain: str, cmdline: list[str]) -> bool:
        if self.domain_pattern is None:
            return False
        if not fnmatch.fnmatchcase(domain, self.domain_pattern):
            return False
        if self.cmdline_pattern is None:
            return True
        joined = " ".join(cmdline)
        return fnmatch.fnmatchcase(joined, self.cmdline_pattern)

    def matches_local(self, port: int) -> bool:
        return self.local and port in self.loopback_ports

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if d["cmdline_pattern"] is None:
            d.pop("cmdline_pattern")
        if d["domain_pattern"] is None:
            d.pop("domain_pattern")
        if not d["local"]:
            d.pop("local")
            d.pop("loopback_ports")
        else:
            d["loopback_ports"] = list(d["loopback_ports"])
        return d


@dataclass
class IgnoredVendor:
    domain_pattern: str
    added_at: str = field(default_factory=_now_iso)

    def matches(self, domain: str) -> bool:
        return fnmatch.fnmatchcase(domain, self.domain_pattern)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class VendorStore:
    """Thread-safe loader/writer for the known- and ignored-vendor lists."""

    def __init__(
        self,
        known_path: Path,
        ignored_path: Path,
        seed_known: dict[str, list[str]] | None = None,
        seed_local: list[tuple[str, tuple[int, ...]]] | None = None,
        allow_broad_ignore: bool = False,
    ):
        self._known_path = known_path
        self._ignored_path = ignored_path
        self._seed_known = seed_known or {}
        self._seed_local = seed_local or []
        self._allow_broad_ignore = allow_broad_ignore
        self._lock = threading.Lock()
        self._known: list[KnownVendor] = []
        self._ignored: list[IgnoredVendor] = []
        # Patterns actually applied by is_ignored(), and broad ones held back.
        self._active_ignored: list[IgnoredVendor] = []
        self._rejected_broad: list[tuple[str, int, int]] = []
        self._suppressed: dict[str, int] = {}
        self._loaded = False

    def load(self) -> None:
        """Idempotently load both files into memory. Seeds known_vendors.jsonl if absent."""
        with self._lock:
            if self._loaded:
                return
            self._known_path.parent.mkdir(parents=True, exist_ok=True)
            if not self._known_path.exists() and (
                self._seed_known or self._seed_local
            ):
                self._seed_known_unlocked()
            self._known = list(_read_jsonl(self._known_path, KnownVendor))
            self._ignored = list(_read_jsonl(self._ignored_path, IgnoredVendor))
            self._refresh_active_ignored_unlocked()
            self._loaded = True

    # -- broad-ignore guard (T3) ---------------------------------------------

    def _catalog_domains_unlocked(self) -> list[str]:
        return [
            v.domain_pattern for v in self._known
            if v.domain_pattern is not None and not v.local
        ]

    def _coverage_unlocked(self, pattern: str) -> tuple[int, int]:
        catalog = self._catalog_domains_unlocked()
        matched = sum(1 for d in catalog if fnmatch.fnmatchcase(d, pattern))
        return matched, len(catalog)

    def ignore_coverage(self, pattern: str) -> tuple[int, int]:
        """(known AI-vendor domains matched by `pattern`, catalog size)."""
        with self._lock:
            return self._coverage_unlocked(pattern)

    def is_broad_ignore(self, pattern: str) -> bool:
        matched, total = self.ignore_coverage(pattern)
        return total > 0 and matched / total >= BROAD_IGNORE_FRACTION

    def _refresh_active_ignored_unlocked(self) -> None:
        active: list[IgnoredVendor] = []
        rejected: list[tuple[str, int, int]] = []
        for v in self._ignored:
            matched, total = self._coverage_unlocked(v.domain_pattern)
            broad = total > 0 and matched / total >= BROAD_IGNORE_FRACTION
            if broad and not self._allow_broad_ignore:
                rejected.append((v.domain_pattern, matched, total))
            else:
                active.append(v)
        self._active_ignored = active
        self._rejected_broad = rejected
        for pattern, matched, total in rejected:
            log.warning(
                "Not applying broad ignore pattern %r from %s: it matches %d of "
                "%d known AI-vendor domains (pass --allow-broad-ignore to "
                "apply it)", pattern, self._ignored_path, matched, total,
            )

    def rejected_broad_ignores(self) -> list[tuple[str, int, int]]:
        """Broad patterns present in the ignore list but not applied."""
        with self._lock:
            return list(self._rejected_broad)

    def pop_suppressed_counts(self) -> dict[str, int]:
        """Return and reset {pattern: matches} since the last call."""
        with self._lock:
            counts, self._suppressed = self._suppressed, {}
            return counts

    def _seed_known_unlocked(self) -> None:
        for provider, domains in self._seed_known.items():
            for domain in domains:
                _append_jsonl(
                    self._known_path,
                    KnownVendor(name=provider, domain_pattern=domain).to_dict(),
                )
        for name, ports in self._seed_local:
            _append_jsonl(
                self._known_path,
                KnownVendor(
                    name=name, local=True, loopback_ports=tuple(ports)
                ).to_dict(),
            )

    def match_known(self, domain: str, cmdline: list[str]) -> KnownVendor | None:
        with self._lock:
            for vendor in self._known:
                if vendor.matches(domain, cmdline):
                    return vendor
        return None

    def match_local(self, port: int) -> KnownVendor | None:
        """Return the local-runtime vendor whose loopback_ports contains `port`.

        Caller is responsible for verifying the flow is loopback — this only
        checks port membership.
        """
        with self._lock:
            for vendor in self._known:
                if vendor.matches_local(port):
                    return vendor
        return None

    def is_ignored(self, domain: str) -> bool:
        with self._lock:
            for v in self._active_ignored:
                if v.matches(domain):
                    self._suppressed[v.domain_pattern] = (
                        self._suppressed.get(v.domain_pattern, 0) + 1
                    )
                    return True
            return False

    def list_known(self) -> list[KnownVendor]:
        with self._lock:
            return list(self._known)

    def list_ignored(self) -> list[IgnoredVendor]:
        with self._lock:
            return list(self._ignored)

    def add_known(self, vendor: KnownVendor) -> None:
        with self._lock:
            self._known.append(vendor)
            _append_jsonl(self._known_path, vendor.to_dict())
            self._refresh_active_ignored_unlocked()

    def add_ignored(self, vendor: IgnoredVendor) -> None:
        with self._lock:
            self._ignored.append(vendor)
            _append_jsonl(self._ignored_path, vendor.to_dict())
            self._refresh_active_ignored_unlocked()

    def remove_known(self, name: str) -> int:
        with self._lock:
            before = len(self._known)
            self._known = [v for v in self._known if v.name != name]
            if len(self._known) != before:
                _rewrite_jsonl(self._known_path, (v.to_dict() for v in self._known))
                self._refresh_active_ignored_unlocked()
            return before - len(self._known)

    def remove_ignored(self, domain_pattern: str) -> int:
        with self._lock:
            before = len(self._ignored)
            self._ignored = [
                v for v in self._ignored if v.domain_pattern != domain_pattern
            ]
            if len(self._ignored) != before:
                _rewrite_jsonl(
                    self._ignored_path, (v.to_dict() for v in self._ignored)
                )
                self._refresh_active_ignored_unlocked()
            return before - len(self._ignored)

    def export(self, out: TextIO) -> None:
        with self._lock:
            json.dump(
                {
                    "known_vendors": [v.to_dict() for v in self._known],
                    "ignored_vendors": [v.to_dict() for v in self._ignored],
                },
                out,
                indent=2,
            )
            out.write("\n")

    def load_from(self, source: TextIO, *, merge: bool) -> tuple[int, int]:
        data = json.load(source)
        new_known = [
            _entry_from_dict(d, KnownVendor) for d in data.get("known_vendors", [])
        ]
        new_ignored = [
            _entry_from_dict(d, IgnoredVendor) for d in data.get("ignored_vendors", [])
        ]
        with self._lock:
            if merge:
                existing_names = {v.name for v in self._known}
                existing_patterns = {v.domain_pattern for v in self._ignored}
                added_known = [v for v in new_known if v.name not in existing_names]
                added_ignored = [
                    v for v in new_ignored if v.domain_pattern not in existing_patterns
                ]
                self._known.extend(added_known)
                self._ignored.extend(added_ignored)
            else:
                self._known = new_known
                self._ignored = new_ignored
                added_known = new_known
                added_ignored = new_ignored
            _rewrite_jsonl(self._known_path, (v.to_dict() for v in self._known))
            _rewrite_jsonl(self._ignored_path, (v.to_dict() for v in self._ignored))
            self._refresh_active_ignored_unlocked()
        return (len(added_known), len(added_ignored))


def _entry_from_dict(data: dict[str, Any], cls):
    fields = {k: data.get(k) for k in cls.__dataclass_fields__ if k in data}
    return cls(**fields)


def _read_jsonl(path: Path, cls):
    if not path.exists():
        return
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield _entry_from_dict(json.loads(line), cls)
                except (json.JSONDecodeError, TypeError) as e:
                    log.warning("Skipping malformed line in %s: %s", path, e)
    except OSError as e:
        log.warning("Failed to read %s: %s", path, e)


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        0o600,
    )
    try:
        os.write(fd, (json.dumps(record) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _rewrite_jsonl(path: Path, records) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as f:
            for record in records:
                f.write(json.dumps(record) + "\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except OSError:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
