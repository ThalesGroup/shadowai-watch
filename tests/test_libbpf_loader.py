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

"""Tests for the CO-RE libbpf loader and probe struct decoding.

Loading/attaching a BPF program needs root and is covered by the integration
harness. Here we test the import-safe surface: object discovery, path
resolution, the libbpf capability check's failure modes, and that the shipped
objects are present and non-empty.
"""

from __future__ import annotations

import struct

import pytest

from shadowai_watch.util import libbpf_loader as L


class TestShippedObjects:
    @pytest.mark.parametrize("name", ["execve", "file", "connect"])
    def test_object_is_shipped_and_nonempty(self, name):
        path = L.object_path(name)
        assert path.exists(), f"{path} missing — run bpf/build.sh"
        # A stripped CO-RE object is a few KB; guard against a truncated/empty
        # artifact sneaking into the wheel.
        assert path.stat().st_size > 1024

    def test_object_path_points_into_package(self):
        p = L.object_path("execve")
        assert p.parent.name == "bpf_obj"
        assert p.name == "execve.bpf.o"


class TestIsSupported:
    def test_reports_missing_libbpf(self, monkeypatch):
        def boom():
            raise L.LibbpfUnavailable("no libbpf")

        monkeypatch.setattr(L, "_load_libbpf", boom)
        ok, reason = L.is_supported()
        assert ok is False
        assert "no libbpf" in reason

    def test_reports_missing_btf(self, monkeypatch):
        monkeypatch.setattr(L, "_load_libbpf", lambda: object())
        monkeypatch.setattr(L.os.path, "exists", lambda p: False)
        ok, reason = L.is_supported()
        assert ok is False
        assert "BTF" in reason

    def test_ok_when_libbpf_and_btf_present(self, monkeypatch):
        monkeypatch.setattr(L, "_load_libbpf", lambda: object())
        monkeypatch.setattr(L.os.path, "exists", lambda p: True)
        ok, reason = L.is_supported()
        assert ok is True
        assert reason == "ok"


class TestTryLoadShortCircuit:
    def test_returns_reason_when_unsupported(self, monkeypatch):
        monkeypatch.setattr(L, "is_supported", lambda: (False, "nope"))
        # Should not attempt to construct/load a BpfObject.
        assert L.try_load("execve", ["handle_exec"]) == "nope"


class TestLibbpfVersionGate:
    """libbpf < 1.0 can't parse modern kernel BTF (ENUM64); it must be rejected."""

    class _FakeOldLib:
        # 0.x libs lack libbpf_major_version — ctypes raises AttributeError.
        def __getattr__(self, name):
            if name in ("libbpf_major_version", "libbpf_minor_version"):
                raise AttributeError(name)
            raise AttributeError(name)

    class _FakeNewLib:
        class _Fn:
            def __init__(self, v):
                self._v = v
                self.restype = None
            def __call__(self):
                return self._v
        def __init__(self, major, minor):
            self.libbpf_major_version = self._Fn(major)
            self.libbpf_minor_version = self._Fn(minor)

    def test_version_of_old_lib_is_none(self):
        assert L._libbpf_version(self._FakeOldLib()) is None

    def test_version_of_new_lib(self):
        assert L._libbpf_version(self._FakeNewLib(1, 3)) == (1, 3)

    def test_old_libbpf_rejected_with_actionable_message(self, monkeypatch):
        # Only an 0.x lib is loadable → _load_libbpf must raise, not accept it.
        monkeypatch.setattr(L, "_candidate_libbpf_paths", lambda: ["libbpf.so.0"])
        monkeypatch.setattr(
            L.ctypes, "CDLL", lambda *a, **k: self._FakeOldLib()
        )
        monkeypatch.setattr(L, "_lib", None)
        with pytest.raises(L.LibbpfUnavailable) as ei:
            L._load_libbpf()
        msg = str(ei.value)
        assert "1.0" in msg and "libbpf1" in msg

    def test_prefers_new_lib_over_old(self, monkeypatch):
        # An old lib first, a new one second → the new one wins.
        monkeypatch.setattr(
            L, "_candidate_libbpf_paths", lambda: ["old", "new"]
        )
        old, new = self._FakeOldLib(), self._FakeNewLib(1, 3)
        loaded = {"old": old, "new": new}
        monkeypatch.setattr(L.ctypes, "CDLL", lambda p, **k: loaded[p])
        monkeypatch.setattr(L, "_configure_prototypes", lambda lib: None)
        monkeypatch.setattr(L, "_lib", None)
        assert L._load_libbpf() is new

    def test_env_override_in_candidates(self, monkeypatch):
        monkeypatch.setenv("SHADOWAI_WATCH_LIBBPF", "/custom/libbpf.so.1")
        assert L._candidate_libbpf_paths()[0] == "/custom/libbpf.so.1"


class TestEventStructSizes:
    """The Python decoders must match the C struct layouts byte-for-byte."""

    def test_execve_event_size(self):
        from shadowai_watch.monitoring import ebpf_execve as m
        # struct exec_event_t { u32 type,pid,ppid,uid,child_pid }
        assert m._EVENT_SIZE == 5 * 4
        assert m._EVENT_SIZE == struct.calcsize(m._EVENT_FMT)

    def test_file_event_layout(self):
        from shadowai_watch.monitoring import ebpf_file as m
        # header: u32 pid,uid,op; s32 flags  then char filename[256]
        assert m._HEADER_SIZE == 4 * 4
        assert m._EVENT_SIZE == m._HEADER_SIZE + 256

    def test_connect_event_size(self):
        from shadowai_watch.discovery import ebpf_connect as m
        # u32 pid,uid,daddr_v4; u16 dport; u8 family,pad; u8 daddr_v6[16]
        assert m._EVENT_SIZE == struct.calcsize(m._EVENT_FMT)
        assert m._EVENT_SIZE == 32


class TestFileSampleDecoding:
    """Exercise the file probe's ring-buffer sample decoder without a kernel."""

    def _sample(self, pid, uid, op, flags, name: bytes):
        from shadowai_watch.monitoring import ebpf_file as m
        header = struct.pack(m._HEADER_FMT, pid, uid, op, flags)
        padded = name.ljust(256, b"\x00")
        return header + padded

    def test_openat_write_classified_and_forwarded(self):
        from shadowai_watch.monitoring.ebpf_file import EbpfFileProbe, O_WRONLY
        got = []
        p = EbpfFileProbe()
        p._callback = lambda pid, path, op, uid: got.append((pid, path, op, uid))
        p._handle_sample(self._sample(111, 222, 1, O_WRONLY, b"/tmp/data.txt"))
        assert got == [(111, "/tmp/data.txt", "open_write", 222)]

    def test_openat_read_noise_filtered(self):
        from shadowai_watch.monitoring.ebpf_file import EbpfFileProbe
        got = []
        p = EbpfFileProbe()
        p._callback = lambda *a: got.append(a)
        # read of a stdlib path -> dropped as noise
        p._handle_sample(self._sample(1, 1, 1, 0, b"/usr/lib/python3.12/os.py"))
        assert got == []

    def test_unlink_forwarded(self):
        from shadowai_watch.monitoring.ebpf_file import EbpfFileProbe, OP_UNLINK
        got = []
        p = EbpfFileProbe()
        p._callback = lambda pid, path, op, uid: got.append(op)
        p._handle_sample(self._sample(5, 5, 2, 0, b"/tmp/gone"))
        assert got == [OP_UNLINK]

    def test_truncated_sample_ignored(self):
        from shadowai_watch.monitoring.ebpf_file import EbpfFileProbe
        got = []
        p = EbpfFileProbe()
        p._callback = lambda *a: got.append(a)
        p._handle_sample(b"\x00\x00")  # shorter than header
        assert got == []


class TestConnectSampleDecoding:
    def _sample(self, pid, uid, daddr_v4, dport, family, v6=b"\x00" * 16):
        from shadowai_watch.discovery import ebpf_connect as m
        return struct.pack(m._EVENT_FMT, pid, uid, daddr_v4, dport, family, 0, v6)

    def test_ipv4_byte_order(self):
        """127.0.0.1 must decode as 127.0.0.1, not the reversed 1.0.0.127."""
        import socket
        from shadowai_watch.discovery.ebpf_connect import EbpfConnectProbe
        from shadowai_watch.discovery.dns_resolver import DnsResolver

        got = []
        c = EbpfConnectProbe(DnsResolver({}, 60.0), None)
        c._tracked_pids.add(999)
        c._on_tracked_connect = lambda pid, ip, port: got.append((ip, port))
        # daddr_v4 holds the network-order bytes as read from the kernel:
        # for 127.0.0.1 that is bytes 7f 00 00 01, i.e. native u32 value below.
        daddr = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]
        c._handle_sample(self._sample(999, 0, daddr, 8080, 2))
        assert got == [("127.0.0.1", 8080)]


class TestOptionalPrograms:
    """B4: handle_exit is optional so new Python code still loads an object
    compiled before that program existed."""

    class _FakeLib:
        def __init__(self, present):
            self.present = set(present)
            self.attached = []

        def bpf_object__find_program_by_name(self, obj, name):
            return name.decode() if name.decode() in self.present else None

        def bpf_program__attach(self, prog):
            self.attached.append(prog)
            return len(self.attached)

    def _obj(self, present):
        obj = object.__new__(L.BpfObject)
        obj._name = "execve"
        obj._lib = self._FakeLib(present)
        obj._obj = 1
        obj._links = []
        return obj

    def test_optional_missing_is_skipped(self):
        obj = self._obj({"handle_exec", "handle_fork"})
        obj.attach_all(["handle_exec", "handle_fork"], ("handle_exit",))
        assert obj._lib.attached == ["handle_exec", "handle_fork"]

    def test_optional_present_is_attached(self):
        obj = self._obj({"handle_exec", "handle_fork", "handle_exit"})
        obj.attach_all(["handle_exec", "handle_fork"], ("handle_exit",))
        assert obj._lib.attached == ["handle_exec", "handle_fork", "handle_exit"]

    def test_required_missing_still_raises(self):
        obj = self._obj({"handle_exec"})
        with pytest.raises(L.LibbpfUnavailable, match="handle_fork"):
            obj.attach_all(["handle_exec", "handle_fork"], ("handle_exit",))


class TestExecveExitEvent:
    def test_exit_sample_fires_exit_callback(self):
        from shadowai_watch.monitoring import ebpf_execve as E

        probe = E.EbpfExecveProbe()
        exits, forks = [], []
        probe._exit_callback = exits.append
        probe._fork_callback = lambda p, c: forks.append((p, c))
        probe._handle_sample(struct.pack(E._EVENT_FMT, E._EVT_FORK, 10, 0, 0, 11))
        probe._handle_sample(struct.pack(E._EVENT_FMT, E._EVT_EXIT, 11, 0, 0, 0))
        assert forks == [(10, 11)]
        assert exits == [11]

    def test_handle_exit_listed_as_optional_everywhere(self):
        from shadowai_watch.discovery import ebpf_connect
        from shadowai_watch.monitoring import ebpf_execve, ebpf_file

        for mod in (ebpf_execve, ebpf_file, ebpf_connect):
            assert "handle_exit" in mod._OPTIONAL_PROGS
            assert "handle_exit" not in mod._PROGS
