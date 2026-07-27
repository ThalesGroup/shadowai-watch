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
