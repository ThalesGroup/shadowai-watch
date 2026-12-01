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

"""Tests for the VendorStore (known + ignored AI vendors)."""

from __future__ import annotations

import io
import json
import os
import threading

import pytest

from shadowai_watch.config import LLM_PROVIDER_DOMAINS, LOCAL_LLM_RUNTIMES
from shadowai_watch.discovery.vendors import (
    IgnoredVendor,
    KnownVendor,
    VendorStore,
)


@pytest.fixture
def store_paths(tmp_path):
    return tmp_path / "known_vendors.jsonl", tmp_path / "ignored_vendors.jsonl"


class TestKnownVendor:
    def test_domain_match_only(self):
        v = KnownVendor(name="x", domain_pattern="*.anthropic.com")
        assert v.matches("api.anthropic.com", ["foo"])
        assert not v.matches("api.openai.com", ["foo"])

    def test_with_cmdline_pattern(self):
        v = KnownVendor(
            name="claude",
            domain_pattern="*.anthropic.com",
            cmdline_pattern="claude*",
        )
        assert v.matches("api.anthropic.com", ["claude", "code"])
        assert not v.matches("api.anthropic.com", ["python", "script.py"])

    def test_serialization_drops_none_cmdline(self):
        d = KnownVendor(name="x", domain_pattern="*.foo.com").to_dict()
        assert "cmdline_pattern" not in d
        assert d["name"] == "x"


class TestLocalKnownVendor:
    def test_local_matches_by_port(self):
        v = KnownVendor(name="ollama", local=True, loopback_ports=(11434,))
        assert v.matches_local(11434)
        assert not v.matches_local(443)

    def test_local_does_not_match_domain(self):
        v = KnownVendor(name="ollama", local=True, loopback_ports=(11434,))
        assert not v.matches("api.anthropic.com", [])

    def test_remote_does_not_match_local(self):
        v = KnownVendor(name="anthropic", domain_pattern="api.anthropic.com")
        assert not v.matches_local(11434)

    def test_local_requires_ports(self):
        with pytest.raises(ValueError):
            KnownVendor(name="bad", local=True)

    def test_remote_requires_domain(self):
        with pytest.raises(ValueError):
            KnownVendor(name="bad")

    def test_serialization_roundtrip(self):
        v = KnownVendor(name="ollama", local=True, loopback_ports=(11434, 11435))
        d = v.to_dict()
        assert d["local"] is True
        assert d["loopback_ports"] == [11434, 11435]
        assert "domain_pattern" not in d
        # Round-trip through the same reader path VendorStore uses.
        from shadowai_watch.discovery.vendors import _entry_from_dict
        v2 = _entry_from_dict(json.loads(json.dumps(d)), KnownVendor)
        assert v2.name == "ollama"
        assert v2.local is True
        assert v2.loopback_ports == (11434, 11435)


class TestIgnoredVendor:
    def test_match(self):
        v = IgnoredVendor(domain_pattern="bedrock-runtime.*.amazonaws.com")
        assert v.matches("bedrock-runtime.us-east-1.amazonaws.com")
        assert not v.matches("api.openai.com")


class TestVendorStoreSeed:
    def test_seeds_from_provider_domains(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path, seed_known=LLM_PROVIDER_DOMAINS)
        store.load()
        entries = store.list_known()
        seeded_names = {e.name for e in entries}
        assert "anthropic" in seeded_names
        assert "openai" in seeded_names
        total_seed = sum(len(v) for v in LLM_PROVIDER_DOMAINS.values())
        assert len(entries) == total_seed

    def test_ignored_starts_empty(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path, seed_known=LLM_PROVIDER_DOMAINS)
        store.load()
        assert store.list_ignored() == []
        assert not ignored_path.exists()

    def test_seed_only_runs_once(self, store_paths):
        known_path, ignored_path = store_paths
        s1 = VendorStore(known_path, ignored_path, seed_known=LLM_PROVIDER_DOMAINS)
        s1.load()
        first_count = len(s1.list_known())

        s2 = VendorStore(known_path, ignored_path, seed_known=LLM_PROVIDER_DOMAINS)
        s2.load()
        assert len(s2.list_known()) == first_count

    def test_no_seed_when_empty(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path, seed_known=None)
        store.load()
        assert store.list_known() == []
        assert not known_path.exists()


class TestVendorStoreCRUD:
    def test_add_known_persists(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(KnownVendor(name="myco", domain_pattern="api.myco.ai"))

        reloaded = VendorStore(known_path, ignored_path)
        reloaded.load()
        names = [e.name for e in reloaded.list_known()]
        assert "myco" in names

    def test_add_ignored_persists(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_ignored(IgnoredVendor(domain_pattern="*.telemetry.example"))

        reloaded = VendorStore(known_path, ignored_path)
        reloaded.load()
        patterns = [e.domain_pattern for e in reloaded.list_ignored()]
        assert "*.telemetry.example" in patterns

    def test_remove_known(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(KnownVendor(name="a", domain_pattern="api.a.com"))
        store.add_known(KnownVendor(name="b", domain_pattern="api.b.com"))
        removed = store.remove_known("a")
        assert removed == 1
        names = [e.name for e in store.list_known()]
        assert "a" not in names
        assert "b" in names

        reloaded = VendorStore(known_path, ignored_path)
        reloaded.load()
        assert [e.name for e in reloaded.list_known()] == ["b"]

    def test_remove_ignored(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_ignored(IgnoredVendor(domain_pattern="*.foo.com"))
        store.add_ignored(IgnoredVendor(domain_pattern="*.bar.com"))
        assert store.remove_ignored("*.foo.com") == 1
        assert store.remove_ignored("*.foo.com") == 0
        assert [e.domain_pattern for e in store.list_ignored()] == ["*.bar.com"]

    def test_match_known(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(
            KnownVendor(
                name="claude",
                domain_pattern="*.anthropic.com",
                cmdline_pattern="claude*",
            )
        )
        assert store.match_known("api.anthropic.com", ["claude", "code"])
        assert not store.match_known("api.openai.com", ["claude", "code"])
        assert not store.match_known("api.anthropic.com", ["python", "x.py"])

    def test_match_local(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(
            KnownVendor(name="ollama", local=True, loopback_ports=(11434,))
        )
        store.add_known(
            KnownVendor(name="anthropic", domain_pattern="api.anthropic.com")
        )
        hit = store.match_local(11434)
        assert hit is not None and hit.name == "ollama"
        # Wrong port
        assert store.match_local(443) is None
        # Remote-only vendor never matches a local lookup
        assert store.match_local(11434).name != "anthropic"

    def test_seed_local_persists(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(
            known_path, ignored_path,
            seed_known=LLM_PROVIDER_DOMAINS,
            seed_local=LOCAL_LLM_RUNTIMES,
        )
        store.load()
        names = {e.name for e in store.list_known() if e.local}
        assert {"ollama", "lmstudio", "vllm"}.issubset(names)
        # Reload preserves the local flag through the file round-trip.
        reloaded = VendorStore(known_path, ignored_path)
        reloaded.load()
        ollama = next(e for e in reloaded.list_known() if e.name == "ollama")
        assert ollama.local is True
        assert ollama.loopback_ports == (11434,)

    def test_is_ignored(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_ignored(IgnoredVendor(domain_pattern="*.telemetry.example"))
        assert store.is_ignored("a.telemetry.example")
        assert not store.is_ignored("api.openai.com")


class TestVendorStoreImportExport:
    def test_export_roundtrip(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(KnownVendor(name="x", domain_pattern="api.x.com"))
        store.add_ignored(IgnoredVendor(domain_pattern="*.bad.com"))

        buf = io.StringIO()
        store.export(buf)
        buf.seek(0)

        # Wipe disk state, load into a fresh store
        known_path.unlink()
        ignored_path.unlink()
        fresh = VendorStore(known_path, ignored_path)
        fresh.load()
        added_k, added_i = fresh.load_from(buf, merge=False)
        assert added_k == 1
        assert added_i == 1
        assert [e.name for e in fresh.list_known()] == ["x"]
        assert [e.domain_pattern for e in fresh.list_ignored()] == ["*.bad.com"]

    def test_merge_skips_duplicates(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(KnownVendor(name="a", domain_pattern="api.a.com"))

        new = io.StringIO(
            json.dumps(
                {
                    "known_vendors": [
                        {"name": "a", "domain_pattern": "api.a.com"},
                        {"name": "b", "domain_pattern": "api.b.com"},
                    ],
                    "ignored_vendors": [],
                }
            )
        )
        added_k, _ = store.load_from(new, merge=True)
        assert added_k == 1
        names = sorted(e.name for e in store.list_known())
        assert names == ["a", "b"]


class TestVendorStoreConcurrency:
    def test_concurrent_appends(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()

        def add(i):
            store.add_known(
                KnownVendor(name=f"vendor{i}", domain_pattern=f"api.{i}.com")
            )

        threads = [threading.Thread(target=add, args=(i,)) for i in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        reloaded = VendorStore(known_path, ignored_path)
        reloaded.load()
        assert len(reloaded.list_known()) == 50


class TestFilePermissions:
    def test_file_mode_is_0600(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        store.add_known(KnownVendor(name="x", domain_pattern="api.x.com"))
        store.add_ignored(IgnoredVendor(domain_pattern="*.bad.com"))
        assert (os.stat(known_path).st_mode & 0o777) == 0o600
        assert (os.stat(ignored_path).st_mode & 0o777) == 0o600



# --- T3: broad-ignore guard --------------------------------------------------


def _seeded(store_paths, **kw):
    known_path, ignored_path = store_paths
    store = VendorStore(known_path, ignored_path, seed_known=LLM_PROVIDER_DOMAINS, **kw)
    store.load()
    return store


class TestBroadIgnoreGuard:
    def test_appended_star_line_is_not_applied(self, store_paths, caplog):
        """The scripted attack: append '*' to the ignore file directly."""
        _seeded(store_paths)  # first run seeds the catalog
        _, ignored_path = store_paths
        with open(ignored_path, "a") as f:
            f.write(json.dumps({"domain_pattern": "*"}) + "\n")
        with caplog.at_level("WARNING"):
            store = _seeded(store_paths)
        assert not store.is_ignored("api.openai.com")
        assert not store.is_ignored("api.anthropic.com")
        pattern, matched, total = store.rejected_broad_ignores()[0]
        assert pattern == "*" and matched == total > 0
        assert any("Not applying broad ignore pattern '*'" in r.getMessage()
                   for r in caplog.records)

    def test_allow_broad_ignore_applies_it(self, store_paths):
        store = _seeded(store_paths, allow_broad_ignore=True)
        store.add_ignored(IgnoredVendor(domain_pattern="*"))
        assert store.is_ignored("api.openai.com")
        assert store.rejected_broad_ignores() == []

    def test_narrow_patterns_still_apply(self, store_paths):
        store = _seeded(store_paths)
        store.add_ignored(IgnoredVendor(domain_pattern="api.deepseek.com"))
        store.add_ignored(IgnoredVendor(domain_pattern="bedrock-runtime.*.amazonaws.com"))
        assert store.is_ignored("api.deepseek.com")
        assert store.is_ignored("bedrock-runtime.eu-west-1.amazonaws.com")
        assert not store.is_ignored("api.openai.com")

    @pytest.mark.parametrize("pattern, broad", [
        ("*", True),
        ("*.*", True),
        ("*.com", True),
        ("api.*", False),           # 7 of 21: below the 50% threshold
        ("*.amazonaws.com", False),
        ("api.openai.com", False),
        ("telemetry.example", False),
    ])
    def test_threshold(self, store_paths, pattern, broad):
        assert _seeded(store_paths).is_broad_ignore(pattern) is broad

    def test_empty_catalog_never_broad(self, store_paths):
        known_path, ignored_path = store_paths
        store = VendorStore(known_path, ignored_path)
        store.load()
        assert store.is_broad_ignore("*") is False

    def test_suppressed_counts(self, store_paths):
        store = _seeded(store_paths)
        store.add_ignored(IgnoredVendor(domain_pattern="api.deepseek.com"))
        for _ in range(3):
            store.is_ignored("api.deepseek.com")
        store.is_ignored("api.openai.com")
        assert store.pop_suppressed_counts() == {"api.deepseek.com": 3}
        assert store.pop_suppressed_counts() == {}

    def test_removing_broad_pattern_clears_rejection(self, store_paths):
        store = _seeded(store_paths)
        store.add_ignored(IgnoredVendor(domain_pattern="*"))
        assert store.rejected_broad_ignores()
        store.remove_ignored("*")
        assert store.rejected_broad_ignores() == []
