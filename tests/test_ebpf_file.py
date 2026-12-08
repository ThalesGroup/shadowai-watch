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

"""Unit tests for the pure-Python parts of shadowai_watch.monitoring.ebpf_file.

The BPF program itself requires root + a loaded CO-RE object and is exercised
by the integration harness, not here. Everything below is import-time-safe.
"""

from __future__ import annotations

import pytest

from shadowai_watch.monitoring.ebpf_file import (
    OP_OPEN_READ,
    OP_OPEN_WRITE,
    OP_UNLINK,
    O_APPEND,
    O_CREAT,
    O_RDWR,
    O_TRUNC,
    O_WRONLY,
    _is_noise,
    classify_open,
)


@pytest.mark.parametrize(
    "flags,expected",
    [
        (0, OP_OPEN_READ),                  # O_RDONLY (0) → read
        (O_WRONLY, OP_OPEN_WRITE),
        (O_RDWR, OP_OPEN_WRITE),
        (O_CREAT, OP_OPEN_WRITE),
        (O_TRUNC, OP_OPEN_WRITE),
        (O_APPEND, OP_OPEN_WRITE),
        (O_WRONLY | O_CREAT | O_TRUNC, OP_OPEN_WRITE),
    ],
)
def test_classify_open(flags, expected):
    assert classify_open(flags) == expected


@pytest.mark.parametrize(
    "path,op,expected",
    [
        ("/usr/lib/python3.12/os.py", OP_OPEN_READ, True),
        ("/usr/local/lib/python3.10/site-packages/foo.py", OP_OPEN_READ, True),
        ("/proc/self/status", OP_OPEN_READ, True),
        ("/sys/fs/cgroup/memory.stat", OP_OPEN_READ, True),
        ("/dev/urandom", OP_OPEN_READ, True),
        ("/tmp/agent_output.txt", OP_OPEN_READ, False),
        ("/home/alice/project/README.md", OP_OPEN_READ, False),
        ("/some/module.pyc", OP_OPEN_READ, True),
        # A bare .so suffix is no longer noise outside library dirs (S1).
        ("/some/lib.so", OP_OPEN_READ, False),
        ("/usr/lib/x86_64-linux-gnu/libssl.so.3", OP_OPEN_READ, True),
        ("/lib64/ld-linux-x86-64.so.2", OP_OPEN_READ, True),
        ("/home/u/.venv/lib/python3.12/site-packages/_cffi.cpython-312.so", OP_OPEN_READ, True),
        ("/opt/google/chrome/libEGL.so", OP_OPEN_READ, True),
        ("/opt/google/chrome/resources.pak", OP_OPEN_READ, True),
        ("/opt/conda/lib/python3.11/json/__init__.py", OP_OPEN_READ, True),
        ("/opt/py311/lib/python3.11/os.py", OP_OPEN_READ, True),
    ],
)
def test_is_noise_reads(path, op, expected):
    assert _is_noise(path, op) is expected


# S1: secret reads that the old prefix/suffix filter silently dropped. Each
# must be logged (not noise).
@pytest.mark.parametrize(
    "path",
    [
        "/proc/self/root/home/u/.ssh/id_ed25519",
        "/proc/thread-self/root/home/u/.aws/credentials",
        "/proc/1234/root/etc/shadow",
        "/proc/self/cwd/.env",
        "/proc/1234/environ",
        "/proc/self/environ",
        "/proc/1234/task/1240/environ",
        "/proc/1234/mem",
        "/proc/1234/maps",
        "/opt/../home/u/.aws/credentials",
        "/usr/lib/python3/../../../home/u/.ssh/id_rsa",
        "/usr/lib/x86_64-linux-gnu/../../../home/u/.netrc",
        "//proc/self/root/home/u/.ssh/id_rsa",
        "/opt/app/.env",
        "/opt/app/config/secrets.yaml",
        "/home/u/secret.so",
        "/tmp/stash/creds.so.1",
        "/sys/../home/u/.config/gh/hosts.yml",
    ],
)
def test_secret_reads_are_not_noise(path):
    assert _is_noise(path, OP_OPEN_READ) is False


def test_possibly_truncated_path_is_never_noise():
    # The BPF event carries at most 255 path bytes. A long ".." chain through a
    # noise dir may have lost its tail; it must not normalise into noise.
    path = "/opt/conda/lib/" + "a/../" * 60
    assert len(path) > 255
    truncated = path[:255]
    assert _is_noise(truncated, OP_OPEN_READ) is False
    # A short path to the same place is still noise.
    assert _is_noise("/opt/conda/lib/a/../x.py", OP_OPEN_READ) is True


def test_proc_status_still_noise():
    assert _is_noise("/proc/1234/status", OP_OPEN_READ) is True
    assert _is_noise("/proc/self/fd/3", OP_OPEN_READ) is True
    assert _is_noise("/proc/1234/root", OP_OPEN_READ) is True  # the link itself


def test_writes_never_considered_noise():
    """Writes to noisy paths still fire; audit must see every mutation."""
    assert _is_noise("/usr/lib/python3.12/os.py", OP_OPEN_WRITE) is False
    assert _is_noise("/proc/self/oom_score_adj", OP_OPEN_WRITE) is False


def test_unlink_never_noise():
    assert _is_noise("/tmp/anything.pyc", OP_UNLINK) is False


def test_handle_sample_classifies_flags_from_kernel():
    """B3: file.bpf.c now forwards open_how.flags for openat2, so a sample
    with write flags must surface as open_write (previously always 0/read)."""
    import struct as _struct

    from shadowai_watch.monitoring.ebpf_file import EbpfFileProbe, _HEADER_FMT

    got = []
    probe = EbpfFileProbe()
    probe._callback = lambda pid, path, op, uid: got.append((pid, path, op, uid))
    name = b"/home/u/.aws/credentials".ljust(256, b"\x00")
    for flags in (O_WRONLY | O_CREAT | O_TRUNC, 0):
        probe._handle_sample(_struct.pack(_HEADER_FMT, 42, 1000, 1, flags) + name)
    assert got == [
        (42, "/home/u/.aws/credentials", OP_OPEN_WRITE, 1000),
        (42, "/home/u/.aws/credentials", OP_OPEN_READ, 1000),
    ]
