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

    def ensure_dirs(self):
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
