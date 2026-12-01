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

"""T2: root trust check walks from the state directory up to / (StrictModes)."""

from __future__ import annotations

import os
import posixpath
import stat
from pathlib import Path

import pytest

from shadowai_watch import config as C
from shadowai_watch.config import ExportConfig, ShadowAIWatchConfig

DIR = stat.S_IFDIR
REG = stat.S_IFREG
LNK = stat.S_IFLNK


class FakeFS:
    """Minimal filesystem model: path -> (type|mode, uid, symlink target)."""

    def __init__(self, entries: dict[str, tuple[int, int, str | None]]):
        self.e = entries

    def _st(self, mode, uid):
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    def lstat(self, p):
        p = str(p)
        if p not in self.e:
            raise FileNotFoundError(p)
        mode, uid, _ = self.e[p]
        return self._st(mode, uid)

    def realpath(self, p):
        parts, out = str(p).strip("/").split("/"), "/"
        for part in parts:
            out = posixpath.join(out, part)
            ent = self.e.get(out)
            if ent and stat.S_ISLNK(ent[0]):
                out = ent[2]
        return out

    def stat(self, p):
        return self.lstat(self.realpath(p))


def _cfg(state_dir: str) -> ShadowAIWatchConfig:
    d = Path(state_dir)
    return ShadowAIWatchConfig(
        log_file=d / "audit.jsonl",
        known_vendors_file=d / "known_vendors.jsonl",
        ignored_vendors_file=d / "ignored_vendors.jsonl",
        export=ExportConfig(spool_file=d / "export_spool.jsonl"),
    )


def _install(monkeypatch, fs: FakeFS):
    monkeypatch.setattr(C, "_lstat", fs.lstat)
    monkeypatch.setattr(C, "_stat", fs.stat)
    monkeypatch.setattr(C, "_realpath", fs.realpath)


def _root_tree(**extra):
    e = {
        "/": (DIR | 0o755, 0, None),
        "/root": (DIR | 0o700, 0, None),
        "/home": (DIR | 0o755, 0, None),
        "/home/u": (DIR | 0o750, 1000, None),
        "/tmp": (DIR | stat.S_ISVTX | 0o777, 0, None),
    }
    e.update(extra)
    return FakeFS(e)


def test_plain_sudo_root_home_is_clean(monkeypatch):
    _install(monkeypatch, _root_tree(**{
        "/root/.shadowai_watch": (DIR | 0o755, 0, None),
        "/root/.shadowai_watch/audit.jsonl": (REG | 0o600, 0, None),
    }))
    assert _cfg("/root/.shadowai_watch").state_trust_warnings(euid=0) == []


def test_user_writable_parent_flagged_even_if_state_dir_is_root_owned(monkeypatch):
    """The sudo -E gap: root creates the state dir inside the user's home; the
    user can rename it away and plant their own."""
    _install(monkeypatch, _root_tree(**{
        "/home/u/.shadowai_watch": (DIR | 0o755, 0, None),
        "/home/u/.shadowai_watch/audit.jsonl": (REG | 0o600, 0, None),
    }))
    problems = _cfg("/home/u/.shadowai_watch").state_trust_warnings(euid=0)
    assert problems == [
        "/home/u (parent of the state directory) is owned by uid 1000, not root"
    ]


def test_fresh_state_dir_under_user_home_flagged(monkeypatch):
    _install(monkeypatch, _root_tree())     # state dir does not exist yet
    problems = _cfg("/home/u/.shadowai_watch").state_trust_warnings(euid=0)
    assert any(p.startswith("/home/u (parent") for p in problems)


def test_sticky_root_owned_tmp_like_parent_accepted(monkeypatch):
    _install(monkeypatch, _root_tree(**{
        "/tmp/sw": (DIR | 0o755, 0, None),
    }))
    assert _cfg("/tmp/sw").state_trust_warnings(euid=0) == []


def test_sticky_parent_not_owned_by_root_flagged(monkeypatch):
    _install(monkeypatch, _root_tree(**{
        "/srv": (DIR | stat.S_ISVTX | 0o777, 1000, None),
        "/srv/sw": (DIR | 0o755, 0, None),
    }))
    problems = _cfg("/srv/sw").state_trust_warnings(euid=0)
    assert problems == [
        "/srv (parent of the state directory) is owned by uid 1000, not root "
        "and is group/other-writable"
    ]


@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757])
def test_world_or_group_writable_root_parent_without_sticky_flagged(monkeypatch, mode):
    _install(monkeypatch, _root_tree(**{
        "/srv": (DIR | mode, 0, None),
        "/srv/sw": (DIR | 0o755, 0, None),
    }))
    problems = _cfg("/srv/sw").state_trust_warnings(euid=0)
    assert problems == ["/srv (parent of the state directory) is group/other-writable"]


def test_sticky_exception_never_applies_to_files(monkeypatch):
    _install(monkeypatch, _root_tree(**{
        "/root/.shadowai_watch": (DIR | 0o755, 0, None),
        "/root/.shadowai_watch/audit.jsonl": (REG | stat.S_ISVTX | 0o666, 0, None),
    }))
    problems = _cfg("/root/.shadowai_watch").state_trust_warnings(euid=0)
    assert problems == ["/root/.shadowai_watch/audit.jsonl is group/other-writable"]


def test_symlinked_parent_owned_by_user_flagged_and_target_walked(monkeypatch):
    _install(monkeypatch, _root_tree(**{
        "/opt": (DIR | 0o755, 0, None),
        "/opt/link": (LNK | 0o777, 1000, "/srv/real"),
        "/srv": (DIR | 0o755, 0, None),
        "/srv/real": (DIR | 0o755, 0, None),
        "/srv/real/sw": (DIR | 0o755, 0, None),
    }))
    problems = _cfg("/opt/link/sw").state_trust_warnings(euid=0)
    assert problems == [
        "/opt/link (parent of the state directory) is a symlink owned by uid 1000"
    ]


def test_root_owned_symlink_parent_ok_but_unsafe_target_flagged(monkeypatch):
    _install(monkeypatch, _root_tree(**{
        "/opt": (DIR | 0o755, 0, None),
        "/opt/link": (LNK | 0o777, 0, "/home/u/real"),
        "/home/u/real": (DIR | 0o755, 0, None),
    }))
    problems = _cfg("/opt/link").state_trust_warnings(euid=0)
    assert problems == [
        "/home/u (parent of the state directory) is owned by uid 1000, not root"
    ]


def test_each_path_reported_once(monkeypatch):
    _install(monkeypatch, _root_tree())
    cfg = _cfg("/home/u/.shadowai_watch")
    cfg.export.spool_file = Path("/home/u/.shadowai_watch/sub/spool.jsonl")
    problems = cfg.state_trust_warnings(euid=0)
    assert sum(p.startswith("/home/u ") for p in problems) == 1


def test_real_filesystem_user_parent_and_symlink(tmp_path):
    """On the real filesystem (as a non-root user running the suite), a state
    dir under a user-owned temp dir, reached through a symlink, is flagged."""
    if os.geteuid() == 0:
        pytest.skip("needs a non-root test user")
    real = tmp_path / "real"
    (real / "sw").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(real)
    problems = _cfg(str(link / "sw")).state_trust_warnings(euid=0)
    assert any(p.startswith(f"{link} (parent") and "symlink" in p for p in problems)
    assert any("not root" in p for p in problems)
