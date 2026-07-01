import os

from shadowai_watch.util.proc_helpers import (
    read_cmdline,
    read_comm,
    read_exe,
    read_cwd,
    read_ppid,
    read_uid,
    read_start_time,
    read_process_info,
    walk_to_root_agent,
)


class TestReadProcessInfo:
    def test_self_process(self):
        pid = os.getpid()
        info = read_process_info(pid)
        assert info is not None
        assert info.pid == pid
        assert info.ppid > 0
        assert len(info.cmdline) > 0
        assert info.start_time > 0

    def test_nonexistent_pid(self):
        info = read_process_info(999999999)
        assert info is None


class TestReadCmdline:
    def test_self(self):
        cmdline = read_cmdline(os.getpid())
        assert cmdline is not None
        assert len(cmdline) > 0

    def test_missing(self):
        assert read_cmdline(999999999) is None


class TestReadComm:
    def test_self(self):
        comm = read_comm(os.getpid())
        assert comm is not None
        assert len(comm) > 0


class TestReadStartTime:
    def test_self(self):
        st = read_start_time(os.getpid())
        assert st > 0

    def test_missing(self):
        st = read_start_time(999999999)
        assert st == 0


class TestWalkToRootAgent:
    def test_self(self):
        pid = os.getpid()
        root = walk_to_root_agent(pid)
        assert root > 0
