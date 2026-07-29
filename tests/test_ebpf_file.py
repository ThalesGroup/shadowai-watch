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
        ("/some/lib.so", OP_OPEN_READ, True),
    ],
)
def test_is_noise_reads(path, op, expected):
    assert _is_noise(path, op) is expected


def test_writes_never_considered_noise():
    """Writes to noisy paths still fire; audit must see every mutation."""
    assert _is_noise("/usr/lib/python3.12/os.py", OP_OPEN_WRITE) is False
    assert _is_noise("/proc/self/oom_score_adj", OP_OPEN_WRITE) is False


def test_unlink_never_noise():
    assert _is_noise("/tmp/anything.pyc", OP_UNLINK) is False
