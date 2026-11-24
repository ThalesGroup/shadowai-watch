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

import os
import pathlib
import stat
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ExportConfig:
    enabled: bool = False
    endpoint_url: str = ""
    export_file: Path | None = None
    api_key: str = ""
    ca_bundle: str | None = None
    verify_tls: bool = True
    batch_size: int = 50
    batch_interval: float = 2.0
    queue_size: int = 5000
    spool_file: Path = field(
        default_factory=lambda: Path.home() / ".shadowai_watch" / "export_spool.jsonl"
    )
    spool_max_size: int = 50 * 1024 * 1024
    retry_max_interval: float = 60.0
    connect_timeout: float = 10.0
    heartbeat_interval: float = 30.0

    def __post_init__(self):
        if not self.endpoint_url:
            self.endpoint_url = os.environ.get("SHADOWAI_WATCH_EXPORT_URL", "")
        if not self.api_key:
            self.api_key = os.environ.get("SHADOWAI_WATCH_EXPORT_API_KEY", "")
        if not self.ca_bundle:
            env_ca = os.environ.get("SHADOWAI_WATCH_EXPORT_CA_BUNDLE", "")
            self.ca_bundle = env_ca if env_ca else None
        env_hb = os.environ.get("SHADOWAI_WATCH_HEARTBEAT_INTERVAL", "")
        if env_hb:
            try:
                self.heartbeat_interval = float(env_hb)
            except ValueError:
                pass
        if self.endpoint_url or self.export_file:
            self.enabled = True


# Seed values for the known-vendors list. The list at
# ~/.shadowai_watch/known_vendors.jsonl is created from this dict on first run
# and is the source of truth thereafter; edits to this constant only affect
# fresh installs.
LLM_PROVIDER_DOMAINS: dict[str, list[str]] = {
    "openai": ["api.openai.com"],
    "anthropic": ["api.anthropic.com"],
    "google": ["generativelanguage.googleapis.com"],
    "mistral": ["api.mistral.ai"],
    "cohere": ["api.cohere.ai", "api.cohere.com"],
    "deepseek": ["api.deepseek.com"],
    "xai": ["api.x.ai"],
    "aws_bedrock": [
        "bedrock-runtime.us-east-1.amazonaws.com",
        "bedrock-runtime.us-west-2.amazonaws.com",
        "bedrock-runtime.eu-west-1.amazonaws.com",
        "bedrock-runtime.ap-northeast-1.amazonaws.com",
        "bedrock-runtime.ap-southeast-1.amazonaws.com",
    ],
    "azure_openai": [
        "eastus.api.cognitive.microsoft.com",
        "westus.api.cognitive.microsoft.com",
        "eastus2.api.cognitive.microsoft.com",
    ],
}


# Seed values for local-LLM runtimes: processes talking to one of these
# (name, loopback_port) pairs on 127.0.0.1 or ::1 are flagged the same as
# remote-vendor connections. Written once to ~/.shadowai_watch/known_vendors.jsonl
# on first run; edits here only affect fresh installs.
LOCAL_LLM_RUNTIMES: list[tuple[str, tuple[int, ...]]] = [
    ("ollama", (11434,)),
    ("lmstudio", (1234,)),
    ("llama_cpp_server", (8080,)),
    ("text_generation_webui", (5000, 7860)),
    ("vllm", (8000,)),
]


# Indirection so tests can model root-owned / sticky directories.
_lstat = os.lstat
_stat = os.stat
_realpath = os.path.realpath


def _owner_mode_issues(st: os.stat_result, *, allow_root_sticky: bool) -> list[str]:
    """Ownership/permission problems for a state path when running as root."""
    issues = []
    if st.st_uid != 0:
        issues.append(f"is owned by uid {st.st_uid}, not root")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        sticky_root = st.st_uid == 0 and st.st_mode & stat.S_ISVTX
        if not (allow_root_sticky and sticky_root):
            issues.append("is group/other-writable")
    return issues


@dataclass
class ShadowAIWatchConfig:
    mode: str = "auto"  # auto, polling, sni, ebpf, all
    scan_interval: float = 0.2
    dns_interval: float = 60.0
    watch_depth: int = 3
    log_file: Path = field(default_factory=lambda: Path.home() / ".shadowai_watch" / "audit.jsonl")
    max_log_size: int = 100 * 1024 * 1024  # 100MB
    dedup_max_entries: int = 10_000
    grace_period: float = 10.0
    provider_domains: dict[str, list[str]] = field(default_factory=lambda: dict(LLM_PROVIDER_DOMAINS))
    local_runtimes: list[tuple[str, tuple[int, ...]]] = field(
        default_factory=lambda: list(LOCAL_LLM_RUNTIMES)
    )
    known_vendors_file: Path = field(
        default_factory=lambda: Path.home() / ".shadowai_watch" / "known_vendors.jsonl"
    )
    ignored_vendors_file: Path = field(
        default_factory=lambda: Path.home() / ".shadowai_watch" / "ignored_vendors.jsonl"
    )
    export: ExportConfig = field(default_factory=ExportConfig)
    # T3: apply ignore patterns that match >= half the known AI vendors.
    allow_broad_ignore: bool = False
    # Per-agent NetworkMonitor bounds (sw-39): already-reported connections
    # (LRU) and reverse-DNS cache (LRU + TTL in seconds).
    net_seen_max: int = 4096
    rdns_cache_max: int = 4096
    rdns_cache_ttl: float = 3600.0

    def state_trust_warnings(self, euid: int | None = None) -> list[str]:
        """T2: when running as root, list state paths a non-root user controls.

        The vendor lists decide what is monitored and the audit log is the
        record. Under `sudo -E` they live in the invoking user's home, so that
        user (or anything running as them, such as the agent being watched)
        can edit them, or rename a root-owned state directory out of the way
        and plant their own. So, like sshd's StrictModes, every directory from
        the state directory up to / must be root-owned and not group/other-
        writable; a group/other-writable directory is accepted only when it
        is sticky AND root-owned (e.g. /tmp). Symlinks on the way that a
        non-root user owns are flagged, and the resolved path is what gets
        walked. Advisory only: nothing is refused.
        """
        if euid is None:
            euid = os.geteuid() if hasattr(os, "geteuid") else -1
        if euid != 0:
            return []
        files = [
            self.known_vendors_file,
            self.ignored_vendors_file,
            self.log_file,
            self.export.spool_file,
        ]
        dirs = sorted({p.parent for p in files})
        problems: list[str] = []
        reported: set[str] = set()

        def add(path, issues, note=""):
            key = str(path)
            if issues and key not in reported:
                reported.add(key)
                problems.append(f"{path}{note} {' and '.join(issues)}")

        for f in files:                      # the state files themselves
            try:
                st = _lstat(f)
            except OSError:
                continue
            issues = ["is a symlink"] if stat.S_ISLNK(st.st_mode) else []
            add(f, issues + _owner_mode_issues(st, allow_root_sticky=False))

        for d in dirs:
            # Literal path: symlinks a non-root user owns (they can repoint them).
            for a in [d, *d.parents]:
                try:
                    st = _lstat(a)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) and st.st_uid != 0:
                    add(a, [f"is a symlink owned by uid {st.st_uid}"],
                        "" if a == d else " (parent of the state directory)")
            # Resolved path, every directory up to /.
            real = pathlib.Path(_realpath(d))
            for a in [real, *real.parents]:
                try:
                    st = _stat(a)
                except OSError:
                    continue
                add(a, _owner_mode_issues(st, allow_root_sticky=True),
                    "" if a == real else " (parent of the state directory)")
        return problems

    def ensure_dirs(self):
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
