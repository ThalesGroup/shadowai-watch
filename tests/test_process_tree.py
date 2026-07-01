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
