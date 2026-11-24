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
import os
import queue
import signal
import threading
import time

from shadowai_watch.audit.event_log import EventLog
from shadowai_watch.config import ShadowAIWatchConfig
from shadowai_watch.discovery.base import DiscoveryBackend
from shadowai_watch.discovery.dns_resolver import DnsResolver
from shadowai_watch.discovery.vendors import VendorStore
from shadowai_watch.discovery.local_loopback_scanner import LocalLoopbackScanner
from shadowai_watch.discovery.proc_scanner import ProcNetScanner
from shadowai_watch.discovery.sni_sniffer import SniSniffer
from shadowai_watch.export.envelope import EnvelopeBuilder
from shadowai_watch.export.file_worker import FileExportWorker
from shadowai_watch.export.host_info import HostInfo
from shadowai_watch.export.queue import ExportQueue
from shadowai_watch.export.terminal_sink import TerminalSink
from shadowai_watch.export.worker import ExportWorker
from shadowai_watch.models import AuditEvent, EventType, ProcessInfo, TrackedAgent
from shadowai_watch.monitoring.command_monitor import CommandMonitor
from shadowai_watch.monitoring.ebpf_execve import EbpfExecveProbe
from shadowai_watch.monitoring.ebpf_file import EbpfFileProbe
from shadowai_watch.monitoring.inotify_watcher import InotifyWatcher
from shadowai_watch.monitoring.network_monitor import NetworkMonitor
from shadowai_watch.monitoring.process_tree import ProcessTree
from shadowai_watch.util.proc_helpers import read_ppid
from shadowai_watch.util.privileges import Privileges

log = logging.getLogger(__name__)

# B4: a tracked non-root pid that has exited is kept in _pid_root this long
# (late connect/file events from other probes' ring buffers may still need
# it), then pruned from the cache and the probes' PID maps.
_PID_EXIT_LINGER = 30.0
# How often to look for exited pids in /proc (covers objects without
# handle_exit and pids whose exit event was lost).
_PID_SWEEP_INTERVAL = 10.0
# T3: how often to report connections suppressed by the ignore list.
_SUPPRESSED_REPORT_INTERVAL = 60.0


def _pid_alive(pid: int) -> bool:
    return os.path.exists(f"/proc/{pid}")


def _derive_heartbeat_url(endpoint_url: str) -> str | None:
    for suffix in ("/api/ingest/events/batch", "/api/ingest/events"):
        if endpoint_url.endswith(suffix):
            return endpoint_url[: -len(suffix)] + "/api/ingest/heartbeat"
    return None


class _QueueSink:
    """Adapts a queue-backed worker to the sink interface (handle/start/stop)."""

    def __init__(self, queue: ExportQueue, worker):
        self._queue = queue
        self._worker = worker

    def handle(self, envelope):
        self._queue.enqueue(envelope)

    def start(self):
        self._worker.start()

    def stop(self, timeout: float = 5.0):
        self._worker.stop(timeout=timeout)


class AgentState:
    """Holds all monitoring state for a single tracked agent."""

    def __init__(self, agent: TrackedAgent, config: ShadowAIWatchConfig):
        self.agent = agent
        self.tree = ProcessTree(agent.root)
        self.command_monitor = CommandMonitor(self.tree)
        self.inotify = InotifyWatcher()
        self.network_monitor = NetworkMonitor(
            seen_max=config.net_seen_max,
            rdns_max=config.rdns_cache_max,
            rdns_ttl=config.rdns_cache_ttl,
        )
        self.grace_deadline: float | None = None

        if agent.root.cwd:
            count = self.inotify.add_watch_recursive(
                agent.root.cwd, max_depth=config.watch_depth
            )
            log.info("Watching %d directories under %s", count, agent.root.cwd)

    def teardown(self):
        self.inotify.close()


class MonitorOrchestrator:
    """Coordinates discovery and monitoring of all AI agents."""

    def __init__(
        self,
        config: ShadowAIWatchConfig,
        *,
        with_polling: bool = True,
        terminal: bool = True,
    ):
        self._config = config

        # Known and ignored AI vendor lists — known is seeded from
        # LLM_PROVIDER_DOMAINS on first run; ignored is empty by default.
        self._vendors = VendorStore(
            known_path=config.known_vendors_file,
            ignored_path=config.ignored_vendors_file,
            seed_known=config.provider_domains,
            seed_local=config.local_runtimes,
            allow_broad_ignore=config.allow_broad_ignore,
        )
        self._vendors.load()

        self._dns = DnsResolver(
            self._provider_dict_from_vendors(), config.dns_interval
        )
        self._scanners: list[DiscoveryBackend] = []
        # ProcNetScanner is the polling baseline. CLI mode selection picks
        # whether to enable it; SNI/eBPF backends are added via add_scanner
        # before run() is called.
        if with_polling:
            self._scanners.append(ProcNetScanner(self._dns, self._vendors))
            self._scanners.append(LocalLoopbackScanner(self._vendors))
        # Guards _agents and _pid_root. Only the main thread mutates _agents
        # (discoveries from SNI/eBPF threads are queued, see
        # _on_agent_found_safe); the eBPF callback threads read it under this
        # lock, so every main-thread mutation takes it too.
        self._scanner_lock = threading.Lock()
        self._discovery_q: "queue.Queue[tuple[ProcessInfo, str, str]]" = queue.Queue()
        # Set by _stop and by queued discoveries so the main loop wakes early.
        self._wake = threading.Event()
        self._step_error_logged: dict[str, float] = {}

        self._sinks: list = []
        self._envelope_builder: EnvelopeBuilder | None = None
        host_info = HostInfo.collect()
        self._envelope_builder = EnvelopeBuilder(host_info)

        if config.export.endpoint_url:
            http_queue = ExportQueue(
                max_size=config.export.queue_size,
                spool_file=config.export.spool_file,
                spool_max_size=config.export.spool_max_size,
            )
            heartbeat_url = _derive_heartbeat_url(config.export.endpoint_url)
            if heartbeat_url is None and config.export.heartbeat_interval > 0:
                log.info(
                    "Heartbeat disabled: endpoint %s does not match /api/ingest/events[/batch]",
                    config.export.endpoint_url,
                )
            self._sinks.append(
                _QueueSink(
                    http_queue,
                    ExportWorker(
                        queue=http_queue,
                        endpoint_url=config.export.endpoint_url,
                        api_key=config.export.api_key,
                        ca_bundle=config.export.ca_bundle,
                        verify_tls=config.export.verify_tls,
                        batch_size=config.export.batch_size,
                        batch_interval=config.export.batch_interval,
                        connect_timeout=config.export.connect_timeout,
                        retry_max_interval=config.export.retry_max_interval,
                        heartbeat_url=heartbeat_url,
                        heartbeat_interval=config.export.heartbeat_interval,
                        host_id=host_info.host_id,
                    ),
                )
            )

        if config.export.export_file:
            file_queue = ExportQueue(
                max_size=config.export.queue_size,
                spool_file=None,  # file sink writes locally; no separate spool needed
                spool_max_size=config.export.spool_max_size,
            )
            self._sinks.append(
                _QueueSink(
                    file_queue,
                    FileExportWorker(
                        queue=file_queue,
                        output_path=config.export.export_file,
                        batch_size=config.export.batch_size,
                        batch_interval=config.export.batch_interval,
                    ),
                )
            )

        if terminal:
            self._sinks.append(TerminalSink())

        on_write = self._fanout_envelope if self._sinks else None

        self._event_log = EventLog(
            config.log_file,
            max_size=config.max_log_size,
            dedup_max=config.dedup_max_entries,
            on_write=on_write,
            envelope_builder=self._envelope_builder,
        )
        self._agents: dict[tuple[int, int], AgentState] = {}
        # pid -> owning agent root pid. Populated at every enrollment point
        # (discovery backfill, exec, fork) so a tracked process can be
        # attributed to its agent even after it has exited or reparented —
        # /proc parent-chain walking fails for both, and Chrome's network
        # processes are short-lived and reparent aggressively.
        self._pid_root: dict[int, int] = {}
        # pid -> monotonic time its exit was first noticed (B4 pruning).
        self._pid_exited: dict[int, float] = {}
        self._next_pid_sweep = 0.0
        self._next_suppressed_report = time.monotonic() + _SUPPRESSED_REPORT_INTERVAL
        self._stop = threading.Event()
        self._privileges = Privileges.detect()
        self._ebpf_execve: EbpfExecveProbe | None = None
        self._ebpf_file: EbpfFileProbe | None = None
        self._ebpf_connect: "EbpfConnectProbe | None" = None

    def enable_ebpf_execve(self) -> bool:
        """Wire in the eBPF execve probe. Returns True if it started."""
        probe = EbpfExecveProbe()
        if not probe.is_available():
            return False
        try:
            probe.start(
                on_exec=self._on_ebpf_exec,
                on_fork=self._on_ebpf_fork,
                on_exit=self._on_ebpf_exit,
            )
        except Exception as e:
            log.warning("eBPF execve probe failed to start: %s", e)
            return False
        self._ebpf_execve = probe
        log.info("eBPF execve probe enabled (short-lived subprocess capture)")
        return True

    def enable_ebpf_file(self) -> bool:
        """Wire in the eBPF file probe. Returns True if it started."""
        probe = EbpfFileProbe()
        if not probe.is_available():
            return False
        try:
            probe.start(on_event=self._on_ebpf_file_event)
        except Exception as e:
            log.warning("eBPF file probe failed to start: %s", e)
            return False
        self._ebpf_file = probe
        log.info("eBPF file probe enabled (openat/unlinkat/renameat)")
        return True

    def register_ebpf_connect(self, probe: "EbpfConnectProbe") -> None:
        """Attach a running EbpfConnectProbe so we can push tracked PIDs to it
        and receive tree-internal connection callbacks (every connect from a
        tracked PID, regardless of destination)."""
        self._ebpf_connect = probe
        probe.set_tracked_connect_callback(self._on_ebpf_tracked_connect)

    def _provider_dict_from_vendors(self) -> dict[str, list[str]]:
        """Map of vendor→domains for DnsResolver.

        Wildcarded known-vendor entries are skipped because
        socket.getaddrinfo can't resolve globs; they're still matched by
        the SNI backend.
        """
        result: dict[str, list[str]] = {}
        for vendor in self._vendors.list_known():
            if vendor.domain_pattern is None:
                continue  # local runtime, no DNS surface
            if any(ch in vendor.domain_pattern for ch in "*?["):
                continue
            result.setdefault(vendor.name, []).append(vendor.domain_pattern)
        return result

    def add_scanner(self, backend: DiscoveryBackend) -> None:
        """Register an additional discovery backend before run() starts.

        Backends are concurrent: polling fires from the main loop in
        scan_once(), event-driven backends call back into _on_agent_found
        from their own threads. _on_agent_found's identity-set check plus
        each backend's own _seen_agents prevent duplicate discovery events.
        """
        self._scanners.append(backend)

    @property
    def vendors(self) -> VendorStore:
        return self._vendors

    def _fanout_envelope(self, envelope: dict):
        for sink in self._sinks:
            try:
                sink.handle(envelope)
            except Exception:
                log.warning("sink %s failed", type(sink).__name__, exc_info=True)

    def run(self):
        self._setup_signals()
        self._config.ensure_dirs()
        self._event_log.open()

        for sink in self._sinks:
            try:
                sink.start()
            except Exception as e:
                log.error("Failed to start sink %s: %s", type(sink).__name__, e)

        backend_names = [type(b).__name__ for b in self._scanners]
        print(f"shadowai_watch v{__import__('shadowai_watch').__version__} — backends: {', '.join(backend_names)}")
        if all(
            isinstance(s, (ProcNetScanner, LocalLoopbackScanner))
            for s in self._scanners
        ):
            interval = self._config.scan_interval
            print(
                f"NOTE: polling backend only (scan interval {interval}s).\n"
                f"      TLS connections shorter than ~{interval}s (failed-auth POSTs, "
                "fast 4xx replies) can fall entirely between polls and be missed.\n"
                "      For guaranteed capture of every connection, enable a kernel-side backend:\n"
                "        sudo setcap cap_net_raw=eip $(readlink -f $(which python3))  # SNI backend\n"
                "        sudo shadowai-watch watch --mode ebpf                           # eBPF backend (CO-RE; needs libbpf1)\n"
                "      COMMAND events only fire when an agent SPAWNS A CHILD PROCESS. "
                "Agents that make HTTP calls inline (e.g. via requests/openai SDKs) emit none."
            )
        self._privileges.print_report()
        print(f"Audit log: {self._config.log_file} (always appending)")
        if self._config.export.endpoint_url:
            print(f"Dashboard export: {self._config.export.endpoint_url}")
        if self._config.export.export_file:
            print(f"File export: {self._config.export.export_file}")

        # Start event-driven backends (SNI sniffer, eBPF probe). They call
        # _on_agent_found directly from their own threads. Backends that
        # fail to start are removed from the live list; if that leaves us
        # with nothing, abort — running with no scanners would be silent.
        live: list[DiscoveryBackend] = []
        for backend in self._scanners:
            start_fn = getattr(backend, "start", None)
            if start_fn is not None and not isinstance(
                backend, (ProcNetScanner, LocalLoopbackScanner)
            ):
                try:
                    start_fn(self._on_agent_found_safe)
                except Exception as e:
                    log.error("Failed to start %s: %s", type(backend).__name__, e)
                    print(
                        f"ERROR: {type(backend).__name__} failed to start: {e}",
                        flush=True,
                    )
                    continue
            live.append(backend)
        self._scanners = live
        if not self._scanners:
            print(
                "FATAL: no discovery backend is running; aborting.",
                flush=True,
            )
            self._stop.set()
            return

        print("Resolving LLM provider domains...")
        self._dns.resolve_all()
        print(f"Tracking {self._dns.ip_count} IPs across {len(self._config.provider_domains)} providers")
        for provider, ips in sorted(self._dns.get_ips_by_provider().items()):
            print(f"  {provider}: {', '.join(sorted(ips))}")
        print("Watching for AI agent connections...\n")

        try:
            self._main_loop()
        except KeyboardInterrupt:
            pass
        finally:
            self._shutdown()

    def _main_loop(self):
        steps = (
            self._drain_discoveries,
            self._dns.maybe_refresh,
            self._discovery_scan,
            self._monitor_agents,
            self._check_agent_exits,
            self._prune_exited_pids,
            self._report_suppressed,
        )
        while not self._stop.is_set():
            t0 = time.monotonic()

            # One failing step must not end the run: log and keep going.
            for step in steps:
                self._run_step(step)

            elapsed = time.monotonic() - t0
            sleep_time = max(0, self._config.scan_interval - elapsed)
            # Clear before the next drain: a discovery queued after this
            # point sets _wake again, so it is never slept through.
            self._wake.wait(sleep_time)
            self._wake.clear()

    def _run_step(self, step) -> None:
        """Run one main-loop step; log (rate-limited) and swallow errors."""
        try:
            step()
        except Exception:
            name = getattr(step, "__name__", repr(step))
            now = time.monotonic()
            last = self._step_error_logged.get(name)
            if last is None or now - last >= 60.0:
                self._step_error_logged[name] = now
                log.exception("main loop step %s failed; continuing", name)

    def _drain_discoveries(self) -> None:
        """Apply discoveries queued by event-driven backends (main thread)."""
        while True:
            try:
                proc_info, provider, domain = self._discovery_q.get_nowait()
            except queue.Empty:
                return
            try:
                self._on_agent_found(proc_info, provider, domain)
            except Exception:
                log.warning(
                    "agent discovery for pid %s failed",
                    getattr(proc_info, "pid", "?"),
                    exc_info=True,
                )

    def _discovery_scan(self):
        for backend in self._scanners:
            scan_fn = getattr(backend, "scan_once", None)
            if scan_fn is None:
                continue
            try:
                discovered = scan_fn()
            except Exception as e:
                log.warning("scan_once failed for %s: %s", type(backend).__name__, e)
                continue
            for proc_info, provider, domain in discovered:
                self._on_agent_found(proc_info, provider, domain)

    def _on_agent_found_safe(self, proc_info: ProcessInfo, provider: str, domain: str):
        """Thread-safe entry point for event-driven backends (SNI, eBPF).

        Only enqueues. The main loop applies the discovery in
        _drain_discoveries, so _agents is only ever mutated on the main
        thread and the main loop never iterates a dict another thread is
        resizing.
        """
        self._discovery_q.put((proc_info, provider, domain))
        self._wake.set()

    def _on_agent_found(self, proc_info: ProcessInfo, provider: str, domain: str):
        """Enroll a newly discovered agent. Main thread only."""
        if proc_info.identity in self._agents:
            return

        runtime = "local" if domain.startswith("local:") else "remote"
        agent = TrackedAgent(
            root=proc_info, provider=provider, domain=domain, runtime=runtime
        )
        state = AgentState(agent, self._config)
        tree_pids = self._existing_tree_pids(state)
        with self._scanner_lock:
            self._enroll_agent(proc_info, state, tree_pids, provider, domain, runtime)

        # Recover connections the subtree already had open before we identified
        # it as an agent (see _backfill_established_connections). Emitted after
        # the discovery event so the agent node exists first.
        self._backfill_established_connections(state)

    def _enroll_agent(
        self,
        proc_info: ProcessInfo,
        state: AgentState,
        tree_pids: set[int],
        provider: str,
        domain: str,
        runtime: str,
    ) -> None:
        """Insert the agent and write its discovery event. Caller holds
        _scanner_lock, so an eBPF callback cannot attribute a child event to
        the agent before AGENT_DISCOVERED is written."""
        self._agents[proc_info.identity] = state
        # Enroll the root AND every process already running under it. An agent
        # is discovered only when it first talks to an LLM endpoint, which can
        # be long after it spawned a subtree (e.g. a browser agent launches
        # Chrome, which reads a page, before the agent makes its first API
        # call). Those pre-existing descendants would otherwise never enter the
        # probe PID maps — the eBPF fork hook only tracks forks that happen
        # after their parent is already tracked — so their connections and file
        # accesses (including exfil from an injected page) would go uncaptured.
        for pid in tree_pids:
            self._pid_root[pid] = proc_info.pid
            self._pid_exited.pop(pid, None)
            if self._ebpf_execve is not None:
                self._ebpf_execve.add_pid(pid)
            if self._ebpf_file is not None:
                self._ebpf_file.add_pid(pid)
            if self._ebpf_connect is not None:
                self._ebpf_connect.add_tracked_pid(pid)

        event = AuditEvent(
            timestamp=AuditEvent.now(),
            event_type=EventType.AGENT_DISCOVERED,
            agent_pid=proc_info.pid,
            agent_start_time=proc_info.start_time,
            data={
                "agent_cmdline": proc_info.cmdline,
                "agent_exe": proc_info.exe_path,
                "agent_cwd": proc_info.cwd,
                "agent_uid": proc_info.uid,
                "llm_provider": provider,
                "llm_domain": domain,
                "llm_runtime": runtime,
            },
        )
        self._event_log.write(event)

    def _existing_tree_pids(self, state: AgentState) -> set[int]:
        """Root PID plus every descendant already running at discovery time.

        Read-only: does not advance the tree's scan state, so the polling
        CommandMonitor still reports these pre-existing processes as commands.
        """
        pids = {state.agent.root.pid}
        try:
            pids.update(state.tree.snapshot_pids())
        except Exception:
            log.warning("initial subtree scan failed", exc_info=True)
        return pids

    def _monitor_agents(self):
        for identity, state in list(self._agents.items()):
            agent_uid = state.agent.root.uid

            # Command monitoring
            cmd_events, exit_events = state.command_monitor.scan()
            for event in cmd_events:
                event.data["agent_uid"] = agent_uid
                event.data["process_tree_depth"] = self._tree_depth(
                    state, event.data.get("process_pid")
                )
                self._event_log.write(event)

            # File monitoring. inotify is the fallback writer only: when the
            # eBPF file probe is active it already captures every write,
            # anywhere, with process_pid (see _on_ebpf_file_event), so an
            # inotify FILE_MODIFIED here would be an unattributable duplicate
            # (no process_pid — the dashboard cannot attach it to a process
            # node). Still drain the fd so its buffer doesn't overflow and
            # read_events keeps auto-watching new directories; only emit when
            # the eBPF file probe is not running.
            inotify_events = state.inotify.read_events()
            if self._ebpf_file is None:
                for ie in inotify_events:
                    event = AuditEvent(
                        timestamp=AuditEvent.now(),
                        event_type=EventType.FILE_MODIFIED,
                        agent_pid=state.agent.root.pid,
                        agent_start_time=state.agent.root.start_time,
                        data={
                            "path": ie.path,
                            "operation": ie.operation,
                            "agent_uid": agent_uid,
                        },
                    )
                    self._event_log.write(event)

            # Also watch cwds of new child processes
            for pid in state.tree.pids:
                proc = state.tree.get_process(pid)
                if proc and proc.cwd and proc.cwd != state.agent.root.cwd:
                    state.inotify.add_watch(proc.cwd)

            # Network monitoring
            net_events = state.network_monitor.scan(
                state.agent.root.pid,
                state.agent.root.start_time,
                state.tree.pids,
            )
            self._emit_network_events(state, net_events, agent_uid)

    def _emit_network_events(self, state: AgentState, net_events: list, agent_uid: int):
        """Enrich and write NetworkMonitor events (shared by polling + backfill)."""
        for event in net_events:
            # Prefer sniffed DNS/SNI or provider domain over the reverse-DNS
            # PTR name the NetworkMonitor already baked into remote_hostname.
            resolved = self._resolve_remote_domain(event.data["remote_ip"])
            if resolved:
                event.data["remote_hostname"] = resolved
            event.data["agent_uid"] = agent_uid
            event.data["process_tree_depth"] = self._tree_depth(
                state, event.data.get("process_pid")
            )
            self._event_log.write(event)

    def _backfill_established_connections(self, state: AgentState):
        """Emit network_connection events for sockets the agent's subtree
        already had open at discovery.

        An agent is discovered only on its first LLM call, which browser agents
        make *after* launching a browser and loading the initial page. That
        page's connection (e.g. to an injected exfil host) opens before
        discovery, so the connect probe — which only tracks post-discovery
        connects — never sees it, and Chrome's keep-alive reuse means later
        navigations to the same host open no new connect() to catch either.
        Scanning /proc/net/tcp across the subtree at discovery recovers those
        still-open sockets. The NetworkMonitor's own _seen set dedups these
        against the polling scans that follow.
        """
        try:
            net_events = state.network_monitor.scan(
                state.agent.root.pid,
                state.agent.root.start_time,
                state.tree.snapshot_pids(),
            )
        except Exception:
            log.warning("established-connection backfill failed", exc_info=True)
            return
        self._emit_network_events(state, net_events, state.agent.root.uid)

    def _on_ebpf_exec(self, proc_info: ProcessInfo, ppid: int):
        """Called from EbpfExecveProbe's thread on every exec in a tracked tree."""
        with self._scanner_lock:
            root_pid, depth = self._find_owning_agent(proc_info.pid)
            if root_pid is None:
                return
            state = self._find_agent_state(root_pid)
            if state is None:
                return
            # New child of a tracked agent — propagate PID to the file/connect
            # probes so their per-PID BPF hash stays in sync with the tree, and
            # cache its owning root so a later connect/file event resolves even
            # after this pid exits.
            self._pid_root[proc_info.pid] = root_pid
            self._pid_exited.pop(proc_info.pid, None)
            if self._ebpf_file is not None:
                self._ebpf_file.add_pid(proc_info.pid)
            if self._ebpf_connect is not None:
                self._ebpf_connect.add_tracked_pid(proc_info.pid)
            event = AuditEvent(
                timestamp=AuditEvent.now(),
                event_type=EventType.COMMAND_EXECUTED,
                agent_pid=state.agent.root.pid,
                agent_start_time=state.agent.root.start_time,
                data={
                    "process_pid": proc_info.pid,
                    "process_ppid": proc_info.ppid,
                    "process_cmdline": proc_info.cmdline,
                    "process_exe": proc_info.exe_path,
                    "process_cwd": proc_info.cwd,
                    "agent_uid": state.agent.root.uid,
                    "process_tree_depth": depth,
                },
            )
            self._event_log.write(event)

    def _on_ebpf_fork(self, parent_pid: int, child_pid: int):
        """Fires per fork/clone inside a tracked tree (execve probe).

        The connect and file BPF programs now self-populate their maps on
        fork in-kernel, so this userspace callback is a backstop. Its remaining
        job is to extend the pid->root cache to the child, resolving via the
        PARENT (already tracked/cached) rather than walking the child's /proc
        entry — which may not exist yet, or ever, for a fork-and-exit worker.
        """
        with self._scanner_lock:
            root_pid, _ = self._find_owning_agent(parent_pid)
            if root_pid is None:
                return
            self._pid_root[child_pid] = root_pid
            self._pid_exited.pop(child_pid, None)
            if self._ebpf_file is not None:
                self._ebpf_file.add_pid(child_pid)
            if self._ebpf_connect is not None:
                self._ebpf_connect.add_tracked_pid(child_pid)

    def _on_ebpf_exit(self, pid: int):
        """A tracked process exited (execve probe, needs handle_exit)."""
        with self._scanner_lock:
            if pid in self._pid_root:
                self._pid_exited.setdefault(pid, time.monotonic())

    def _report_suppressed(self, now: float | None = None) -> None:
        """T3: periodically say how much the ignore list suppressed, so a
        planted or overly broad pattern is visible (stderr/log only; no new
        event type, which the dashboard would reject)."""
        now = time.monotonic() if now is None else now
        if now < self._next_suppressed_report:
            return
        self._next_suppressed_report = now + _SUPPRESSED_REPORT_INTERVAL
        counts = self._vendors.pop_suppressed_counts()
        if not counts:
            return
        detail = ", ".join(f"{p!r}: {n}" for p, n in sorted(counts.items()))
        log.warning(
            "Ignore list suppressed %d connection(s) in the last %ds (%s)",
            sum(counts.values()), int(_SUPPRESSED_REPORT_INTERVAL), detail,
        )

    def _prune_exited_pids(self, now: float | None = None) -> None:
        """Forget tracked non-root pids that exited over _PID_EXIT_LINGER ago.

        Bounds _pid_root and the probes' PID maps/sets. Without it they only
        shrank when a whole agent exited, so a long-running browser agent
        filled the 8,192-entry BPF maps and new children went untracked.
        """
        now = time.monotonic() if now is None else now
        with self._scanner_lock:
            roots = {ident[0] for ident in self._agents}
            if now >= self._next_pid_sweep and os.path.isdir("/proc"):
                self._next_pid_sweep = now + _PID_SWEEP_INTERVAL
                for pid in self._pid_root:
                    if pid not in roots and pid not in self._pid_exited \
                            and not _pid_alive(pid):
                        self._pid_exited[pid] = now
            expired = [
                pid for pid, t in self._pid_exited.items()
                if now - t >= _PID_EXIT_LINGER
            ]
            for pid in expired:
                del self._pid_exited[pid]
                if pid in roots:
                    continue  # agent roots are removed by _check_agent_exits
                self._pid_root.pop(pid, None)
                if self._ebpf_execve is not None:
                    self._ebpf_execve.remove_pid(pid)
                if self._ebpf_file is not None:
                    self._ebpf_file.remove_pid(pid)
                if self._ebpf_connect is not None:
                    self._ebpf_connect.remove_tracked_pid(pid)

    def _on_ebpf_file_event(self, pid: int, path: str, operation: str, uid: int):
        """Fires per openat/unlinkat/renameat/mkdirat inside a tracked tree."""
        with self._scanner_lock:
            root_pid, depth = self._find_owning_agent(pid)
            if root_pid is None:
                return
            state = self._find_agent_state(root_pid)
            if state is None:
                return
            etype = (
                EventType.FILE_ACCESSED
                if operation == "open_read"
                else EventType.FILE_MODIFIED
            )
            event = AuditEvent(
                timestamp=AuditEvent.now(),
                event_type=etype,
                agent_pid=state.agent.root.pid,
                agent_start_time=state.agent.root.start_time,
                data={
                    "path": path,
                    "operation": operation,
                    "process_pid": pid,
                    "agent_uid": state.agent.root.uid,
                    "process_tree_depth": depth,
                },
            )
            self._event_log.write(event)

    def _resolve_remote_domain(self, ip: str) -> str | None:
        """Best-known domain for a destination IP, or None if unknown.

        Priority: actual observed DNS/SNI (highest fidelity) -> known-provider
        forward-resolution map. Reverse-DNS PTR and the raw-IP fallback are
        handled by the callers.
        """
        # 1. Sniffed DNS/SNI (actual observed domain)
        for backend in self._scanners:
            if isinstance(backend, SniSniffer):
                name = backend.lookup_domain(ip)
                if name:
                    return name
        # 2. Known-provider forward-resolution map
        hit = self._dns.lookup(ip)
        if hit:
            return hit[1]
        return None

    def _on_ebpf_tracked_connect(self, pid: int, remote_ip: str, remote_port: int):
        """Fires per outbound TCP connect from a tracked PID (any destination).

        Complements the polling NetworkMonitor: this catches sub-poll flows
        (curl to localhost, fast 4xx replies) that would otherwise fall
        between /proc/net/tcp scans.
        """
        with self._scanner_lock:
            root_pid, depth = self._find_owning_agent(pid)
            if root_pid is None:
                return
            state = self._find_agent_state(root_pid)
            if state is None:
                return
            event = AuditEvent(
                timestamp=AuditEvent.now(),
                event_type=EventType.NETWORK_CONNECTION,
                agent_pid=state.agent.root.pid,
                agent_start_time=state.agent.root.start_time,
                data={
                    "process_pid": pid,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "remote_hostname": self._resolve_remote_domain(remote_ip) or remote_ip,
                    "state": "SYN_SENT",
                    "source": "ebpf",
                    "agent_uid": state.agent.root.uid,
                    "process_tree_depth": depth,
                },
            )
            self._event_log.write(event)

    def _find_owning_agent(self, pid: int) -> tuple[int | None, int]:
        """Resolve pid -> (agent root pid, depth).

        Consults the pid->root cache first: it is authoritative and, unlike a
        /proc parent-chain walk, survives the pid exiting or reparenting (both
        routine for Chrome's short-lived network processes). The /proc walk is
        the fallback for pids the cache hasn't recorded yet, and any root it
        finds is cached so a later event for the same pid resolves even after
        the process is gone.
        """
        tracked_roots = {ident[0] for ident in self._agents}
        cached_root = self._pid_root.get(pid)
        if cached_root is not None and cached_root in tracked_roots:
            return cached_root, self._pid_depth(pid, cached_root)

        depth = 0
        current = pid
        visited: set[int] = set()
        while current and current not in visited and depth < 64:
            if current in tracked_roots:
                self._pid_root[pid] = current
                return current, depth
            visited.add(current)
            parent = read_ppid(current)
            if parent is None or parent == current:
                break
            current = parent
            depth += 1
        return None, 0

    def _pid_depth(self, pid: int, root_pid: int) -> int:
        """Best-effort tree depth from pid up to root via /proc; 0 if unknown.

        Depth is advisory metadata, so an unwalkable (exited) pid degrades to 0
        rather than dropping the event.
        """
        depth = 0
        current = pid
        visited: set[int] = set()
        while current and current != root_pid and current not in visited and depth < 64:
            visited.add(current)
            parent = read_ppid(current)
            if parent is None or parent == current:
                return 0
            current = parent
            depth += 1
        return depth if current == root_pid else 0

    def _find_agent_state(self, root_pid: int) -> AgentState | None:
        for (pid, _), state in self._agents.items():
            if pid == root_pid:
                return state
        return None

    @staticmethod
    def _tree_depth(state: AgentState, child_pid: int | None) -> int:
        if child_pid is None:
            return 0
        depth = 0
        current_pid = child_pid
        root_pid = state.agent.root.pid
        visited = set()
        while current_pid and current_pid != root_pid and current_pid not in visited:
            visited.add(current_pid)
            proc = state.tree.get_process(current_pid)
            if proc is None:
                break
            current_pid = proc.ppid
            depth += 1
        return depth

    def _check_agent_exits(self):
        now = time.monotonic()
        to_remove = []

        # Iterate a snapshot; removal below happens under the lock.
        for identity, state in list(self._agents.items()):
            if state.tree.is_root_alive():
                state.grace_deadline = None
                continue

            if state.grace_deadline is None:
                state.grace_deadline = now + self._config.grace_period
                log.info("Agent PID %d exited, grace period started", identity[0])
                continue

            if now >= state.grace_deadline:
                to_remove.append(identity)

        for identity in to_remove:
            with self._scanner_lock:
                state = self._agents.pop(identity, None)
                if state is None:
                    continue
                root_pid = state.agent.root.pid
                if self._ebpf_execve is not None:
                    self._ebpf_execve.remove_pid(root_pid)
                if self._ebpf_file is not None:
                    self._ebpf_file.remove_pid(root_pid)
                if self._ebpf_connect is not None:
                    self._ebpf_connect.remove_tracked_pid(root_pid)
                # Drop this agent's pid->root cache entries so the map doesn't
                # grow without bound across many short-lived agents.
                dropped = [p for p, r in self._pid_root.items() if r == root_pid]
                for p in dropped:
                    del self._pid_root[p]
                    self._pid_exited.pop(p, None)
                    # Also clear the agent's descendants from the probe maps;
                    # previously only the root was removed and the rest leaked.
                    if p == root_pid:
                        continue
                    if self._ebpf_execve is not None:
                        self._ebpf_execve.remove_pid(p)
                    if self._ebpf_file is not None:
                        self._ebpf_file.remove_pid(p)
                    if self._ebpf_connect is not None:
                        self._ebpf_connect.remove_tracked_pid(p)
            duration = time.time() - state.agent.discovered_at
            event = AuditEvent(
                timestamp=AuditEvent.now(),
                event_type=EventType.AGENT_EXITED,
                agent_pid=identity[0],
                agent_start_time=identity[1],
                data={
                    "duration_seconds": round(duration, 1),
                    "total_events": self._event_log.event_count,
                },
            )
            self._event_log.write(event)
            state.teardown()
            for backend in self._scanners:
                forget_fn = getattr(backend, "forget_agent", None)
                if forget_fn is not None:
                    forget_fn(identity)

    def _shutdown(self):
        log.info("Shutting down...")
        if self._ebpf_execve is not None:
            try:
                self._ebpf_execve.stop()
            except Exception as e:
                log.warning("stop() failed for eBPF execve probe: %s", e)
        if self._ebpf_file is not None:
            try:
                self._ebpf_file.stop()
            except Exception as e:
                log.warning("stop() failed for eBPF file probe: %s", e)
        for backend in self._scanners:
            stop_fn = getattr(backend, "stop", None)
            if stop_fn is not None and not isinstance(
                backend, (ProcNetScanner, LocalLoopbackScanner)
            ):
                try:
                    stop_fn()
                except Exception as e:
                    log.warning("stop() failed for %s: %s", type(backend).__name__, e)
        for sink in self._sinks:
            try:
                sink.stop()
            except Exception as e:
                log.warning("Failed to stop sink %s: %s", type(sink).__name__, e)
        for state in list(self._agents.values()):
            state.teardown()
        self._event_log.close()
        print(f"\nShutdown complete. {self._event_log.event_count} events logged.")

    def _setup_signals(self):
        def handler(signum, frame):
            self._stop.set()
            self._wake.set()

        signal.signal(signal.SIGINT, handler)
        signal.signal(signal.SIGTERM, handler)
