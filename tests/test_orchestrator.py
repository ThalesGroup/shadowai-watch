import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from shadowai_watch.config import ShadowAIWatchConfig, ExportConfig
from shadowai_watch.discovery.vendors import KnownVendor
from shadowai_watch.models import EventType, ProcessInfo, TrackedAgent
from shadowai_watch.monitoring.orchestrator import AgentState, MonitorOrchestrator
from shadowai_watch.util.proc_helpers import read_process_info


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Point all `Path.home()`-derived config defaults at a tmpdir."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    # Blank out env-var sources so ExportConfig doesn't inherit ambient state.
    for var in (
        "SHADOWAI_WATCH_EXPORT_URL",
        "SHADOWAI_WATCH_EXPORT_API_KEY",
        "SHADOWAI_WATCH_EXPORT_CA_BUNDLE",
    ):
        monkeypatch.delenv(var, raising=False)
    return tmp_path


def _bare_config(tmp_path: Path) -> ShadowAIWatchConfig:
    """Config with no export, no dashboard, log_file under tmp_path."""
    return ShadowAIWatchConfig(
        log_file=tmp_path / "audit.jsonl",
        known_vendors_file=tmp_path / "known.jsonl",
        ignored_vendors_file=tmp_path / "ignored.jsonl",
        export=ExportConfig(spool_file=tmp_path / "spool.jsonl"),
    )


def _bare_orchestrator(tmp_path: Path) -> MonitorOrchestrator:
    """Orchestrator with no sinks, no polling scanner — cheapest possible."""
    return MonitorOrchestrator(
        _bare_config(tmp_path),
        with_polling=False,
        terminal=False,
    )


class TestPureLogic:
    def test_provider_dict_filters_wildcards(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        orch.vendors.add_known(
            KnownVendor(name="acme", domain_pattern="api.acme.com")
        )
        orch.vendors.add_known(
            KnownVendor(name="star", domain_pattern="*.wildcard.com")
        )
        result = orch._provider_dict_from_vendors()
        assert result.get("acme") == ["api.acme.com"]
        assert "star" not in result  # wildcards are excluded

    def test_add_scanner_registers_backend(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        before = len(orch._scanners)

        class FakeBackend:
            def scan_once(self):
                return []

        fake = FakeBackend()
        orch.add_scanner(fake)
        assert orch._scanners[-1] is fake
        assert len(orch._scanners) == before + 1

    def test_vendors_property_returns_store(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        assert orch.vendors is orch._vendors

    def test_tree_depth_none_child_returns_zero(self, tmp_path, isolated_home):
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="test", domain="example.com")
        state = AgentState(agent, _bare_config(tmp_path))
        try:
            assert MonitorOrchestrator._tree_depth(state, None) == 0
            # Root pid itself is depth 0 (the loop exits immediately).
            assert MonitorOrchestrator._tree_depth(state, info.pid) == 0
        finally:
            state.teardown()

    def test_tree_depth_missing_pid_terminates(self, tmp_path, isolated_home):
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="test", domain="example.com")
        state = AgentState(agent, _bare_config(tmp_path))
        try:
            # A pid that isn't in the tree walks until proc lookup fails.
            depth = MonitorOrchestrator._tree_depth(state, 999999999)
            assert depth >= 0  # doesn't loop forever


        finally:
            state.teardown()


class TestFanout:
    def test_fanout_reaches_all_sinks(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)

        received_a: list[dict] = []
        received_b: list[dict] = []

        class Sink:
            def __init__(self, bucket):
                self._b = bucket

            def handle(self, envelope):
                self._b.append(envelope)

        orch._sinks = [Sink(received_a), Sink(received_b)]
        env = {"schema_version": "1.0", "event": {"event_type": "test"}}
        orch._fanout_envelope(env)
        assert received_a == [env]
        assert received_b == [env]

    def test_fanout_isolates_failing_sink(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        received: list[dict] = []

        class Broken:
            def handle(self, envelope):
                raise RuntimeError("kaboom")

        class Working:
            def handle(self, envelope):
                received.append(envelope)

        orch._sinks = [Broken(), Working()]
        env = {"schema_version": "1.0", "event": {"event_type": "test"}}
        orch._fanout_envelope(env)  # must not raise
        assert received == [env]


class TestAgentLifecycle:
    def test_on_agent_found_writes_discovery_event(
        self, tmp_path, isolated_home
    ):
        orch = _bare_orchestrator(tmp_path)
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            orch._event_log.open()
            orch._on_agent_found(info, "test-provider", "test.example.com")

            # The agent is now tracked and one AGENT_DISCOVERED line is
            # written to the audit log.
            assert info.identity in orch._agents

            # Same identity a second time → idempotent no-op.
            orch._on_agent_found(info, "test-provider", "test.example.com")
            orch._event_log.close()

            with open(orch._event_log._log_file) as f:
                lines = [json.loads(l) for l in f if l.strip()]
            assert len(lines) == 1
            ev = lines[0]["event"]
            assert ev["event_type"] == EventType.AGENT_DISCOVERED.value
            assert ev["agent_pid"] == info.pid
            assert ev["llm_provider"] == "test-provider"
            # Remote domains get the "remote" runtime tag.
            assert ev["llm_runtime"] == "remote"
        finally:
            for state in orch._agents.values():
                state.teardown()

    def test_on_agent_found_marks_local_runtime(
        self, tmp_path, isolated_home
    ):
        orch = _bare_orchestrator(tmp_path)
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            orch._event_log.open()
            orch._on_agent_found(
                info, "ollama", "local:ollama:127.0.0.1:11434"
            )
            orch._event_log.close()

            with open(orch._event_log._log_file) as f:
                ev = [json.loads(l) for l in f if l.strip()][0]["event"]
            assert ev["llm_runtime"] == "local"
            assert ev["llm_domain"] == "local:ollama:127.0.0.1:11434"
            state = orch._agents[info.identity]
            assert state.agent.runtime == "local"
        finally:
            for state in orch._agents.values():
                state.teardown()


class TestGracePeriod:
    def test_grace_deadline_arms_on_first_dead_scan(
        self, tmp_path, isolated_home
    ):
        """On the first scan where the root is dead, only the grace deadline
        should be armed — no AGENT_EXITED event should be emitted yet."""
        config = _bare_config(tmp_path)
        config.grace_period = 5.0  # far in the future
        orch = MonitorOrchestrator(config, with_polling=False, terminal=False)
        orch._event_log.open()

        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, config)

        # Stub is_root_alive → False so the exit branch fires.
        state.tree.is_root_alive = lambda: False
        orch._agents[info.identity] = state

        orch._check_agent_exits()
        assert state.grace_deadline is not None
        assert info.identity in orch._agents  # not evicted yet
        orch._event_log.close()

        # No AGENT_EXITED line written.
        with open(config.log_file) as f:
            lines = [json.loads(l) for l in f if l.strip()]
        assert not any(
            l["event"]["event_type"] == EventType.AGENT_EXITED.value
            for l in lines
        )

    def test_zero_grace_fires_exit_event(self, tmp_path, isolated_home):
        config = _bare_config(tmp_path)
        config.grace_period = 0.0
        orch = MonitorOrchestrator(config, with_polling=False, terminal=False)
        orch._event_log.open()

        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, config)
        state.tree.is_root_alive = lambda: False
        orch._agents[info.identity] = state

        # First call arms grace; second (already past deadline) evicts.
        orch._check_agent_exits()
        orch._check_agent_exits()
        assert info.identity not in orch._agents

        orch._event_log.close()
        with open(config.log_file) as f:
            lines = [json.loads(l) for l in f if l.strip()]
        exits = [
            l for l in lines
            if l["event"]["event_type"] == EventType.AGENT_EXITED.value
        ]
        assert len(exits) == 1
        assert exits[0]["event"]["agent_pid"] == info.pid

    def test_alive_root_clears_grace_deadline(self, tmp_path, isolated_home):
        config = _bare_config(tmp_path)
        orch = MonitorOrchestrator(config, with_polling=False, terminal=False)
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, config)
        state.grace_deadline = time.monotonic() + 100
        state.tree.is_root_alive = lambda: True
        orch._agents[info.identity] = state

        orch._check_agent_exits()
        assert state.grace_deadline is None
        state.teardown()


class TestAgentState:
    def test_teardown_closes_inotify(self, tmp_path, isolated_home):
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, _bare_config(tmp_path))
        state.teardown()
        # Idempotent — second call must not raise.
        state.teardown()
