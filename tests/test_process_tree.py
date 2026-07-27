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

from shadowai_watch.monitoring.process_tree import ProcessTree
from shadowai_watch.util.proc_helpers import read_process_info


class TestProcessTree:
    def test_self_tree(self):
        info = read_process_info(os.getpid())
        assert info is not None
        tree = ProcessTree(info)
        assert tree.contains_pid(os.getpid())
        assert info.identity in tree.identities

    def test_detect_child(self):
        info = read_process_info(os.getpid())
        assert info is not None
        tree = ProcessTree(info)

        # Spawn a child that sleeps
        child = subprocess.Popen(["sleep", "10"])
        time.sleep(0.2)

        try:
            new_procs, exited = tree.scan()
            child_pids = [p.pid for p in new_procs]
            assert child.pid in child_pids
        finally:
            child.terminate()
            child.wait()

    def test_detect_child_exit(self):
        info = read_process_info(os.getpid())
        assert info is not None
        tree = ProcessTree(info)

        child = subprocess.Popen(["sleep", "10"])
        time.sleep(0.2)
        tree.scan()  # pick up the child

        child.terminate()
        child.wait()
        time.sleep(0.2)

        _, exited = tree.scan()
        exited_pids = [pid for pid, _ in exited]
        assert child.pid in exited_pids

    def test_root_alive(self):
        info = read_process_info(os.getpid())
        assert info is not None
        tree = ProcessTree(info)
        assert tree.is_root_alive()

    def test_detect_child_forked_from_worker_thread(self):
        # Chrome forks its renderer/network processes from a worker THREAD, so
        # the children appear under /proc/<pid>/task/<tid>/children, never under
        # the main thread's list. Reading only the main thread's children misses
        # the entire subtree. Reproduce: a helper process that spawns a
        # grandchild from a non-main thread; the grandchild must be discovered.
        helper_src = (
            "import subprocess, threading, time, sys\n"
            "def worker():\n"
            "    p = subprocess.Popen(['sleep','10'])\n"
            "    sys.stdout.write(str(p.pid)+'\\n'); sys.stdout.flush()\n"
            "    time.sleep(10)\n"
            "t = threading.Thread(target=worker); t.start()\n"
            "time.sleep(10)\n"
        )
        helper = subprocess.Popen(
            ["python3", "-c", helper_src], stdout=subprocess.PIPE, text=True
        )
        try:
            grandchild_pid = int(helper.stdout.readline().strip())
            time.sleep(0.3)
            info = read_process_info(helper.pid)
            assert info is not None
            tree = ProcessTree(info)
            pids = tree.snapshot_pids()
            # Both the helper and the thread-spawned grandchild must be found.
            assert helper.pid in pids
            assert grandchild_pid in pids, (
                f"grandchild {grandchild_pid} forked from a worker thread was "
                f"missed; snapshot={sorted(pids)}"
            )
        finally:
            helper.terminate()
            helper.wait()
