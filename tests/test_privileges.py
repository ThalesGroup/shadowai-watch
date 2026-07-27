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

import errno
import io
import os
import socket

import pytest

from shadowai_watch.util import privileges as priv_module
from shadowai_watch.util.privileges import Privileges


class TestDetect:
    def test_returns_privileges_instance(self):
        p = Privileges.detect()
        assert isinstance(p, Privileges)
        assert isinstance(p.is_root, bool)
        assert isinstance(p.can_read_other_fd, bool)
        assert isinstance(p.can_ebpf, bool)
        assert isinstance(p.can_net_raw, bool)
        assert isinstance(p.ptrace_scope, int)

    def test_is_root_matches_geteuid(self):
        p = Privileges.detect()
        assert p.is_root == (os.geteuid() == 0)

    def test_forced_root_sets_read_other_fd(self, monkeypatch):
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        # Force AF_PACKET open to fail so we don't accidentally pass CAP_NET_RAW.
        monkeypatch.setattr(
            socket, "socket",
            lambda *a, **kw: (_ for _ in ()).throw(PermissionError()),
        )
        # Force ptrace_scope file read to succeed so we don't touch the real
        # filesystem in the "root" test.
        monkeypatch.setattr(
            "builtins.open",
            lambda *a, **kw: (_ for _ in ()).throw(FileNotFoundError()),
        )
        # Force the CO-RE load probe to fail so can_ebpf is deterministic.
        monkeypatch.setattr(
            "shadowai_watch.util.libbpf_loader.try_load",
            lambda *a, **kw: "forced-unavailable",
        )

        p = Privileges.detect()
        assert p.is_root is True
        assert p.can_read_other_fd is True
        assert p.can_ebpf is False

    def test_non_root_listdir_denied(self, monkeypatch):
        monkeypatch.setattr(os, "geteuid", lambda: 1000)

        real_listdir = os.listdir

        def fake_listdir(path):
            if path == "/proc/1/fd":
                raise PermissionError("nope")
            return real_listdir(path)

        monkeypatch.setattr(os, "listdir", fake_listdir)
        monkeypatch.setattr(
            socket, "socket",
            lambda *a, **kw: (_ for _ in ()).throw(PermissionError()),
        )

        p = Privileges.detect()
        assert p.is_root is False
        assert p.can_read_other_fd is False
        # eBPF only ever tries when is_root; non-root path guarantees False.
        assert p.can_ebpf is False

    def test_ptrace_scope_missing_defaults_to_one(self, monkeypatch):
        real_open = open

        def fake_open(path, *a, **kw):
            if str(path) == "/proc/sys/kernel/yama/ptrace_scope":
                raise FileNotFoundError()
            return real_open(path, *a, **kw)

        monkeypatch.setattr("builtins.open", fake_open)
        p = Privileges.detect()
        assert p.ptrace_scope == 1

    def test_ptrace_scope_reads_value(self, monkeypatch):
        real_open = open

        def fake_open(path, *a, **kw):
            if str(path) == "/proc/sys/kernel/yama/ptrace_scope":
                return io.StringIO("2\n")
            return real_open(path, *a, **kw)

        monkeypatch.setattr("builtins.open", fake_open)
        p = Privileges.detect()
        assert p.ptrace_scope == 2

    def test_af_packet_denied_sets_can_net_raw_false(self, monkeypatch):
        real_socket = socket.socket

        def fake_socket(family, *a, **kw):
            if family == socket.AF_PACKET:
                raise PermissionError(errno.EPERM, "denied")
            return real_socket(family, *a, **kw)

        monkeypatch.setattr(socket, "socket", fake_socket)
        p = Privileges.detect()
        assert p.can_net_raw is False


class TestPrintReport:
    def test_prints_all_capability_lines(self, capsys):
        p = Privileges.detect()
        p.print_report()
        out = capsys.readouterr().out
        assert "Capabilities:" in out
        assert "/proc/net/tcp" in out
        assert "Cross-UID process discovery" in out
        assert "Same-UID process monitoring" in out
        assert "File monitoring" in out
        assert "AF_PACKET socket" in out
        assert "eBPF probes" in out

    def test_non_root_note(self, capsys):
        p = Privileges(
            is_root=False, can_read_other_fd=False, can_ebpf=False,
            can_net_raw=False, ptrace_scope=1,
        )
        p.print_report()
        out = capsys.readouterr().out
        assert "Running as non-root" in out

    def test_root_no_non_root_note(self, capsys):
        p = Privileges(
            is_root=True, can_read_other_fd=True, can_ebpf=True,
            can_net_raw=True, ptrace_scope=0,
        )
        p.print_report()
        out = capsys.readouterr().out
        assert "Running as non-root" not in out
