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

import os
import subprocess
import time

from shadowai_watch.models import EventType
from shadowai_watch.monitoring.command_monitor import CommandMonitor
from shadowai_watch.monitoring.process_tree import ProcessTree
from shadowai_watch.util.proc_helpers import read_process_info


class TestCommandMonitor:
    def test_empty_tree_returns_no_events(self):
        info = read_process_info(os.getpid())
        assert info is not None
        monitor = CommandMonitor(ProcessTree(info))
        cmd_events, exit_events = monitor.scan()
        assert cmd_events == []
        assert exit_events == []

    def test_child_spawn_emits_command_executed(self):
        info = read_process_info(os.getpid())
        assert info is not None
        monitor = CommandMonitor(ProcessTree(info))
        monitor.scan()  # baseline: pick up any pre-existing children

        child = subprocess.Popen(["sleep", "10"])
        try:
            time.sleep(0.2)
            cmd_events, exit_events = monitor.scan()

            child_events = [
                e for e in cmd_events if e.data.get("process_pid") == child.pid
            ]
            assert len(child_events) == 1
            ev = child_events[0]
            assert ev.event_type == EventType.COMMAND_EXECUTED
            assert ev.agent_pid == os.getpid()
            assert ev.data["process_ppid"] == os.getpid()
            assert "sleep" in " ".join(ev.data["process_cmdline"])
        finally:
            child.terminate()
            child.wait()

    def test_child_exit_emits_agent_exited(self):
        info = read_process_info(os.getpid())
        assert info is not None
        monitor = CommandMonitor(ProcessTree(info))

        child = subprocess.Popen(["sleep", "10"])
        time.sleep(0.2)
        monitor.scan()  # pick up the child

        child.terminate()
        child.wait()
        time.sleep(0.2)

        _, exit_events = monitor.scan()
        exited_pids = [e.data.get("exited_pid") for e in exit_events]
        assert child.pid in exited_pids
        exit_ev = next(e for e in exit_events if e.data.get("exited_pid") == child.pid)
        assert exit_ev.event_type == EventType.AGENT_EXITED
        assert exit_ev.agent_pid == os.getpid()

    def test_root_exit_is_not_reported(self):
        """The root process's own identity must never appear in exit_events —
        command_monitor.py:48 explicitly guards against it."""
        info = read_process_info(os.getpid())
        assert info is not None
        monitor = CommandMonitor(ProcessTree(info))
        _, exit_events = monitor.scan()
        for ev in exit_events:
            assert ev.data.get("exited_pid") != os.getpid()
