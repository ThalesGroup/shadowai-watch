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

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from shadowai_watch.config import ShadowAIWatchConfig, ExportConfig
from shadowai_watch.discovery.sni_sniffer import SniSniffer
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

    def test_resolve_remote_domain_prefers_sniffed_over_provider(
        self, tmp_path, isolated_home
    ):
        orch = _bare_orchestrator(tmp_path)
        # Provider map knows the IP as one domain...
        orch._dns._ip_to_provider["1.2.3.4"] = ("openai", "api.openai.com")

        # ...but a sniffer observed a more specific real domain for it.
        sniffer = SniSniffer(orch.vendors)
        sniffer._observed_dns["1.2.3.4"] = ("sniffed.example.com", 0.0)
        orch.add_scanner(sniffer)

        assert orch._resolve_remote_domain("1.2.3.4") == "sniffed.example.com"

    def test_resolve_remote_domain_falls_back_to_provider(
        self, tmp_path, isolated_home
    ):
        orch = _bare_orchestrator(tmp_path)
        orch._dns._ip_to_provider["1.2.3.4"] = ("openai", "api.openai.com")
        # Sniffer present but has not observed this IP.
        sniffer = SniSniffer(orch.vendors)
        orch.add_scanner(sniffer)
        assert orch._resolve_remote_domain("1.2.3.4") == "api.openai.com"

    def test_resolve_remote_domain_unknown_returns_none(
        self, tmp_path, isolated_home
    ):
        orch = _bare_orchestrator(tmp_path)
        assert orch._resolve_remote_domain("9.9.9.9") is None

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


class TestInotifySuppression:
    """When the eBPF file probe is active, inotify FILE_MODIFIED events are
    redundant (eBPF captures every write with process_pid) and would be
    unattributable duplicates, so they must not be emitted. When it is
    inactive, inotify remains the fallback writer."""

    def _stub_agent(self, orch, tmp_path):
        """Register an AgentState for this process and stub the other monitors
        so _monitor_agents only exercises the inotify branch."""
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, _bare_config(tmp_path))
        state.command_monitor.scan = lambda: ([], [])
        state.network_monitor.scan = lambda *a, **k: []
        orch._agents[info.identity] = state
        return state

    def _fake_inotify(self, state):
        from shadowai_watch.monitoring.inotify_watcher import InotifyEvent

        calls = {"n": 0}

        def read_events():
            calls["n"] += 1
            return [
                InotifyEvent(
                    wd=1,
                    mask=0x2,
                    cookie=0,
                    name="out.txt",
                    path="/tmp/out.txt",
                    operation="modify",
                )
            ]

        state.inotify.read_events = read_events
        return calls

    def _file_modified_lines(self, orch):
        with open(orch._event_log._log_file) as f:
            lines = [json.loads(l) for l in f if l.strip()]
        return [
            l for l in lines
            if l["event"]["event_type"] == EventType.FILE_MODIFIED.value
        ]

    def test_suppressed_when_ebpf_file_active(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        orch._event_log.open()
        state = self._stub_agent(orch, tmp_path)
        calls = self._fake_inotify(state)
        orch._ebpf_file = object()  # sentinel: only `is not None` is checked
        try:
            orch._monitor_agents()
            orch._event_log.close()
            # fd was still drained, but no event emitted.
            assert calls["n"] == 1
            assert self._file_modified_lines(orch) == []
        finally:
            state.teardown()

    def test_emitted_when_ebpf_file_inactive(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        orch._event_log.open()
        state = self._stub_agent(orch, tmp_path)
        self._fake_inotify(state)
        assert orch._ebpf_file is None
        try:
            orch._monitor_agents()
            orch._event_log.close()
            fm = self._file_modified_lines(orch)
            assert len(fm) == 1
            ev = fm[0]["event"]
            assert ev["path"] == "/tmp/out.txt"
            assert ev["operation"] == "modify"
            assert "process_pid" not in ev  # inotify fallback has no PID
        finally:
            state.teardown()


class _RecordingProbe:
    """Fake connect/file probe that records add_pid/add_tracked_pid calls."""

    def __init__(self):
        self.added: list[int] = []

    def add_pid(self, pid: int):
        self.added.append(pid)

    def add_tracked_pid(self, pid: int):
        self.added.append(pid)


class TestForkPropagation:
    """A forked child that never calls execve (e.g. a Chrome renderer /
    network-service process) must still be propagated into the connect and
    file probe PID maps, or its connections and file accesses go uncaptured.
    Regression for exfil connections made by browser renderer subprocesses
    being invisible in the audit log."""

    def _register_self_as_agent(self, orch, tmp_path):
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, _bare_config(tmp_path))
        orch._agents[info.identity] = state
        return state

    def test_fork_propagates_child_to_connect_and_file_probes(
        self, tmp_path, isolated_home
    ):
        orch = _bare_orchestrator(tmp_path)
        state = self._register_self_as_agent(orch, tmp_path)
        connect_probe = _RecordingProbe()
        file_probe = _RecordingProbe()
        orch._ebpf_connect = connect_probe
        orch._ebpf_file = file_probe
        # A real child of this process, so _find_owning_agent walks /proc up to
        # os.getpid() (the registered agent root) without needing a real fork
        # event from the kernel.
        child = subprocess.Popen(["sleep", "5"])
        try:
            orch._on_ebpf_fork(os.getpid(), child.pid)
            assert child.pid in connect_probe.added
            assert child.pid in file_probe.added
        finally:
            child.terminate()
            child.wait()
            state.teardown()

    def test_discovery_backfills_existing_subtree(self, tmp_path, isolated_home):
        # An agent is discovered only when it first talks to an LLM, which may
        # be long after it spawned a subtree. Those pre-existing children must
        # be enrolled into the probe maps at discovery, not just the root.
        orch = _bare_orchestrator(tmp_path)
        connect_probe = _RecordingProbe()
        file_probe = _RecordingProbe()
        execve_probe = _RecordingProbe()
        orch._ebpf_connect = connect_probe
        orch._ebpf_file = file_probe
        orch._ebpf_execve = execve_probe
        # A real child of this process that exists BEFORE discovery fires.
        child = subprocess.Popen(["sleep", "5"])
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            orch._event_log.open()
            orch._on_agent_found(info, "t", "test.example.com")
            orch._event_log.close()
            # Root and the pre-existing child both enrolled in every probe.
            for probe in (connect_probe, file_probe, execve_probe):
                assert info.pid in probe.added
                assert child.pid in probe.added
        finally:
            child.terminate()
            child.wait()
            for state in orch._agents.values():
                state.teardown()

    def test_discovery_backfill_preserves_command_events(
        self, tmp_path, isolated_home
    ):
        # Enrolling the existing subtree must be read-only w.r.t. the tree's
        # scan state, so the polling CommandMonitor still reports those
        # pre-existing descendants as command_executed on its first scan.
        orch = _bare_orchestrator(tmp_path)
        orch._ebpf_connect = _RecordingProbe()
        child = subprocess.Popen(["sleep", "5"])
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            orch._event_log.open()
            orch._on_agent_found(info, "t", "test.example.com")
            state = orch._agents[info.identity]
            # Stub out the other monitors so only command scanning runs.
            state.inotify.read_events = lambda: []
            state.network_monitor.scan = lambda *a, **k: []
            orch._monitor_agents()
            orch._event_log.close()
            with open(orch._event_log._log_file) as f:
                lines = [json.loads(l) for l in f if l.strip()]
            cmd_pids = {
                l["event"].get("process_pid")
                for l in lines
                if l["event"]["event_type"] == EventType.COMMAND_EXECUTED.value
            }
            assert child.pid in cmd_pids
        finally:
            child.terminate()
            child.wait()
            for state in orch._agents.values():
                state.teardown()

    def test_connect_attributed_after_pid_exits(self, tmp_path, isolated_home):
        # A short-lived process (e.g. a Chrome network process) can connect and
        # exit before the userspace ringbuf callback runs. Walking /proc then
        # fails, but the pid->root cache (populated at fork/exec/backfill) must
        # still attribute the connection to its agent.
        orch = _bare_orchestrator(tmp_path)
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, _bare_config(tmp_path))
        orch._agents[info.identity] = state
        # A pid that does not exist in /proc (already "exited"), known only via
        # the cache as owned by our agent root.
        dead_pid = 999_999_999
        orch._pid_root[dead_pid] = info.pid
        try:
            orch._event_log.open()
            orch._on_ebpf_tracked_connect(dead_pid, "172.66.147.243", 80)
            orch._event_log.close()
            with open(orch._event_log._log_file) as f:
                lines = [json.loads(l) for l in f if l.strip()]
            nets = [
                l for l in lines
                if l["event"]["event_type"] == EventType.NETWORK_CONNECTION.value
            ]
            assert len(nets) == 1
            ev = nets[0]["event"]
            assert ev["process_pid"] == dead_pid
            assert ev["remote_ip"] == "172.66.147.243"
            assert ev["remote_port"] == 80
            assert ev["agent_pid"] == info.pid
        finally:
            state.teardown()

    def test_agent_exit_clears_pid_root_cache(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, _bare_config(tmp_path))
        state.tree.is_root_alive = lambda: False  # force exit path
        orch._agents[info.identity] = state
        orch._pid_root[info.pid] = info.pid
        orch._pid_root[555_000] = info.pid  # a descendant
        orch._pid_root[555_001] = 424242    # unrelated agent — must survive
        try:
            orch._event_log.open()
            orch._check_agent_exits()  # arms grace deadline
            state.grace_deadline = 0    # force expiry
            orch._check_agent_exits()   # evicts the agent
            orch._event_log.close()
            assert info.pid not in orch._pid_root
            assert 555_000 not in orch._pid_root
            assert orch._pid_root.get(555_001) == 424242
        finally:
            state.teardown()

    def test_fork_ignores_child_outside_tracked_tree(self, tmp_path, isolated_home):
        orch = _bare_orchestrator(tmp_path)
        # No agent registered — the child's parent chain reaches no tracked root.
        connect_probe = _RecordingProbe()
        file_probe = _RecordingProbe()
        orch._ebpf_connect = connect_probe
        orch._ebpf_file = file_probe
        child = subprocess.Popen(["sleep", "5"])
        try:
            orch._on_ebpf_fork(os.getpid(), child.pid)
            assert connect_probe.added == []
            assert file_probe.added == []
        finally:
            child.terminate()
            child.wait()


class TestEstablishedConnectionBackfill:
    """A browser agent opens its first page connection before its first LLM
    call (which is what triggers discovery), so that connection predates
    tracking. Discovery must scan /proc/net/tcp across the subtree and emit a
    network_connection for sockets that are already open."""

    def _net_events(self, orch):
        with open(orch._event_log._log_file) as f:
            lines = [json.loads(l) for l in f if l.strip()]
        return [
            l["event"] for l in lines
            if l["event"]["event_type"] == EventType.NETWORK_CONNECTION.value
        ]

    def test_backfills_socket_open_before_discovery(self, tmp_path, isolated_home):
        import socket

        # A listener + an established client socket owned by THIS process,
        # opened before _on_agent_found runs.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        lport = listener.getsockname()[1]
        client = socket.create_connection(("127.0.0.1", lport))
        server_conn, _ = listener.accept()

        orch = _bare_orchestrator(tmp_path)
        info = read_process_info(os.getpid())
        assert info is not None
        try:
            orch._event_log.open()
            orch._on_agent_found(info, "t", "test.example.com")
            orch._event_log.close()
            nets = self._net_events(orch)
            # The established socket to our listener must be among the emitted
            # connections, attributed to this process.
            hit = [
                e for e in nets
                if e.get("remote_port") == lport
                and e.get("process_pid") == info.pid
            ]
            assert hit, f"backfill missed the pre-discovery connection; got {nets}"
            assert hit[0]["state"] == "ESTABLISHED"
        finally:
            for state in orch._agents.values():
                state.teardown()
            client.close()
            server_conn.close()
            listener.close()


class TestAgentState:
    def test_teardown_closes_inotify(self, tmp_path, isolated_home):
        info = read_process_info(os.getpid())
        assert info is not None
        agent = TrackedAgent(root=info, provider="t", domain="d")
        state = AgentState(agent, _bare_config(tmp_path))
        state.teardown()
        # Idempotent — second call must not raise.
        state.teardown()


# --- B2: thread-safety of the agent table ---------------------------------
#
# These tests replace AgentState and Privileges.detect with fakes so they need
# no /proc, inotify or AF_PACKET and also run on non-Linux dev machines.

import threading

from shadowai_watch.monitoring import orchestrator as orch_mod


class _FakeTree:
    def __init__(self):
        self.pids: set[int] = set()
        self.alive = True

    def is_root_alive(self):
        return self.alive

    def snapshot_pids(self):
        return set()

    def get_process(self, pid):
        return None


class _FakeState:
    def __init__(self, agent, config):
        self.agent = agent
        self.tree = _FakeTree()
        self.grace_deadline = None
        self.command_monitor = type("CM", (), {"scan": lambda self: ([], [])})()
        self.inotify = type("IN", (), {"read_events": lambda self: []})()
        self.network_monitor = type(
            "NM", (), {"scan": lambda self, *a, **k: []}
        )()
        self.torn_down = False

    def teardown(self):
        self.torn_down = True


def _proc(pid: int) -> ProcessInfo:
    return ProcessInfo(
        pid=pid, ppid=1, uid=1000, comm="agent", cmdline=["agent"],
        exe_path="/usr/bin/agent", cwd="", start_time=pid * 10,
    )


@pytest.fixture
def fake_runtime(monkeypatch):
    monkeypatch.setattr(orch_mod, "AgentState", _FakeState)
    monkeypatch.setattr(
        orch_mod.Privileges, "detect", classmethod(lambda cls: object())
    )
    monkeypatch.setattr(orch_mod, "read_ppid", lambda pid: None)


class TestAgentTableThreadSafety:
    def test_threaded_discovery_is_queued_not_applied(
        self, tmp_path, isolated_home, fake_runtime
    ):
        orch = _bare_orchestrator(tmp_path)
        orch._event_log.open()
        try:
            t = threading.Thread(
                target=orch._on_agent_found_safe,
                args=(_proc(4242), "p", "api.example.com"),
            )
            t.start()
            t.join()
            # Not applied from the backend thread ...
            assert orch._agents == {}
            assert orch._wake.is_set()
            # ... only when the main loop drains the queue.
            orch._drain_discoveries()
            assert (4242, 42420) in orch._agents
        finally:
            orch._event_log.close()

    def test_stress_discovery_vs_exits_and_callbacks(
        self, tmp_path, isolated_home, fake_runtime
    ):
        """A thread hammering _on_agent_found_safe and another hammering the
        eBPF callbacks while the main thread runs monitor/exit passes must
        never raise (regression: 'dictionary changed size during iteration'
        ended the run)."""
        config = _bare_config(tmp_path)
        config.grace_period = 0.0
        orch = MonitorOrchestrator(config, with_polling=False, terminal=False)
        orch._event_log.open()
        n_agents = 1000
        stop = threading.Event()
        errors: list[BaseException] = []

        def discover():
            try:
                for pid in range(10_000, 10_000 + n_agents):
                    orch._on_agent_found_safe(_proc(pid), "p", "api.example.com")
            except BaseException as e:  # pragma: no cover - failure path
                errors.append(e)

        def callbacks():
            try:
                while not stop.is_set():
                    for pid in (10_000, 10_500, 10_999):
                        orch._on_ebpf_tracked_connect(pid, "203.0.113.1", 443)
                        orch._on_ebpf_fork(pid, pid + 100_000)
                        orch._on_ebpf_file_event(pid, "/tmp/x", "open_read", 1000)
                    # Real probe threads block in ring-buffer poll between
                    # events; a tight loop would just starve the main thread
                    # of the (unfair) lock.
                    time.sleep(0.0002)
            except BaseException as e:  # pragma: no cover - failure path
                errors.append(e)

        threads = [threading.Thread(target=discover), threading.Thread(target=callbacks)]
        for t in threads:
            t.start()
        seen: set[tuple[int, int]] = set()
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                orch._drain_discoveries()
                orch._monitor_agents()
                for ident, state in list(orch._agents.items()):
                    seen.add(ident)
                    state.tree.alive = False  # every agent exits immediately
                orch._check_agent_exits()
                orch._check_agent_exits()
                if not threads[0].is_alive() and orch._discovery_q.empty() \
                        and not orch._agents:
                    break
        finally:
            stop.set()
            for t in threads:
                t.join(timeout=10)
            orch._event_log.close()

        assert errors == []
        assert len(seen) == n_agents
        assert orch._agents == {}
        # pid->root cache is pruned with each exited agent.
        assert all(r not in range(10_000, 10_000 + n_agents)
                   for r in orch._pid_root.values())

    def test_main_loop_survives_failing_step(
        self, tmp_path, isolated_home, fake_runtime, caplog
    ):
        orch = _bare_orchestrator(tmp_path)
        orch._config.scan_interval = 0.0
        calls = {"monitor": 0, "exits": 0}

        def boom():
            calls["monitor"] += 1
            raise RuntimeError("dictionary changed size during iteration")

        def exits():
            calls["exits"] += 1
            if calls["exits"] >= 5:
                orch._stop.set()

        boom.__name__ = "_monitor_agents"
        orch._monitor_agents = boom
        orch._check_agent_exits = exits
        orch._dns.maybe_refresh = lambda: None
        with caplog.at_level("ERROR", logger=orch_mod.__name__):
            orch._main_loop()
        assert calls["exits"] == 5  # loop kept going after each failure
        # Rate-limited: one traceback, not one per iteration.
        failures = [r for r in caplog.records if "_monitor_agents" in r.getMessage()]
        assert len(failures) == 1


# --- B4: pruning exited pids ------------------------------------------------


class _MapProbe:
    """Fake execve/file/connect probe recording map adds and removes."""

    def __init__(self):
        self.pids: set[int] = set()
        self.removed: list[int] = []

    def add_pid(self, pid):
        self.pids.add(pid)

    add_tracked_pid = add_pid

    def remove_pid(self, pid):
        self.pids.discard(pid)
        self.removed.append(pid)

    remove_tracked_pid = remove_pid


class TestExitedPidPruning:
    def _orch(self, tmp_path, monkeypatch):
        orch = _bare_orchestrator(tmp_path)
        orch._event_log.open()
        self.probes = [_MapProbe(), _MapProbe(), _MapProbe()]
        orch._ebpf_execve, orch._ebpf_file, orch._ebpf_connect = self.probes
        # Agent root 500 with child 501 (via fork callback).
        orch._on_agent_found(_proc(500), "p", "api.example.com")
        orch._on_ebpf_fork(500, 501)
        orch._on_ebpf_fork(500, 502)
        assert {500, 501, 502} <= set(orch._pid_root)
        monkeypatch.setattr(orch_mod.os.path, "isdir", lambda p: False)  # no sweep
        return orch

    def test_exit_event_prunes_after_linger(self, tmp_path, isolated_home,
                                            fake_runtime, monkeypatch):
        orch = self._orch(tmp_path, monkeypatch)
        orch._on_ebpf_exit(501)
        t_exit = orch._pid_exited[501]
        orch._prune_exited_pids(now=t_exit + 1)
        assert 501 in orch._pid_root  # still attributable for late events
        orch._prune_exited_pids(now=t_exit + orch_mod._PID_EXIT_LINGER + 1)
        assert 501 not in orch._pid_root
        assert all(501 in p.removed for p in self.probes)
        assert 502 in orch._pid_root and 500 in orch._pid_root
        orch._event_log.close()

    def test_refork_of_same_pid_cancels_prune(self, tmp_path, isolated_home,
                                              fake_runtime, monkeypatch):
        orch = self._orch(tmp_path, monkeypatch)
        orch._on_ebpf_exit(501)
        t_exit = orch._pid_exited[501]
        orch._on_ebpf_fork(500, 501)  # pid reused inside the tracked tree
        orch._prune_exited_pids(now=t_exit + orch_mod._PID_EXIT_LINGER + 1)
        assert 501 in orch._pid_root
        orch._event_log.close()

    def test_root_never_pruned_here(self, tmp_path, isolated_home,
                                    fake_runtime, monkeypatch):
        orch = self._orch(tmp_path, monkeypatch)
        orch._on_ebpf_exit(500)
        t_exit = orch._pid_exited[500]
        orch._prune_exited_pids(now=t_exit + orch_mod._PID_EXIT_LINGER + 1)
        assert 500 in orch._pid_root  # _check_agent_exits owns the root
        assert all(500 not in p.removed for p in self.probes)
        orch._event_log.close()

    def test_proc_sweep_finds_exits_without_exit_events(
            self, tmp_path, isolated_home, fake_runtime, monkeypatch):
        """Objects built before handle_exit emit no exit events; the /proc
        sweep still bounds the cache and maps."""
        orch = self._orch(tmp_path, monkeypatch)
        monkeypatch.setattr(orch_mod.os.path, "isdir", lambda p: True)
        monkeypatch.setattr(orch_mod, "_pid_alive", lambda pid: pid != 502)
        orch._prune_exited_pids(now=1000.0)
        assert 502 in orch._pid_exited and 501 not in orch._pid_exited
        orch._prune_exited_pids(now=1000.0 + orch_mod._PID_EXIT_LINGER)
        assert 502 not in orch._pid_root
        assert all(502 in p.removed for p in self.probes)
        orch._event_log.close()

    def test_agent_exit_clears_descendants_from_probe_maps(
            self, tmp_path, isolated_home, fake_runtime, monkeypatch):
        orch = self._orch(tmp_path, monkeypatch)
        orch._config.grace_period = 0.0
        state = next(iter(orch._agents.values()))
        state.tree.alive = False
        orch._check_agent_exits()
        orch._check_agent_exits()
        assert orch._agents == {}
        assert orch._pid_root == {}
        for p in self.probes:
            assert {500, 501, 502} <= set(p.removed)
            assert not (p.pids & {500, 501, 502})
        orch._event_log.close()

    def test_bounded_under_churn(self, tmp_path, isolated_home, fake_runtime,
                                 monkeypatch):
        """Many short-lived children: the cache stays bounded."""
        orch = self._orch(tmp_path, monkeypatch)
        now = 0.0
        for i in range(20_000):
            child = 10_000 + i
            orch._on_ebpf_fork(500, child)
            orch._on_ebpf_exit(child)
            orch._pid_exited[child] = now
            if i % 100 == 0:
                orch._prune_exited_pids(now=now)
            now += 0.01
        orch._prune_exited_pids(now=now + orch_mod._PID_EXIT_LINGER)
        assert len(orch._pid_root) <= 3
        orch._event_log.close()



class TestSuppressedReport:
    def test_reports_counts_periodically(self, tmp_path, isolated_home,
                                         fake_runtime, caplog):
        from shadowai_watch.discovery.vendors import IgnoredVendor

        orch = _bare_orchestrator(tmp_path)
        orch.vendors.add_ignored(IgnoredVendor(domain_pattern="api.deepseek.com"))
        for _ in range(4):
            orch.vendors.is_ignored("api.deepseek.com")
        start = orch._next_suppressed_report
        with caplog.at_level("WARNING", logger=orch_mod.__name__):
            orch._report_suppressed(now=start - 1)  # not due yet
            assert not caplog.records
            orch._report_suppressed(now=start)
        msgs = [r.getMessage() for r in caplog.records]
        assert len(msgs) == 1
        assert "suppressed 4 connection(s)" in msgs[0]
        assert "'api.deepseek.com': 4" in msgs[0]
        caplog.clear()
        with caplog.at_level("WARNING", logger=orch_mod.__name__):
            orch._report_suppressed(now=start + 10_000)  # nothing new
        assert not caplog.records
