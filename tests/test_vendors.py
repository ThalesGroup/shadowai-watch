"""Tests for the VendorStore (known + ignored AI vendors)."""

from __future__ import annotations

import io
import json
import os
import threading

import pytest

from shadowai_watch.config import LLM_PROVIDER_DOMAINS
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
