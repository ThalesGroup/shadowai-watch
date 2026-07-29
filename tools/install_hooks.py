#!/usr/bin/env python3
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

"""Install shadowai-watch's git hooks into .git/hooks.

Hooks live under version control in ``tools/hooks/`` (``.git/hooks`` itself is
not tracked). This copies them into place and makes them executable. Idempotent
— re-run any time to refresh.

    make hooks        # or: python3 tools/install_hooks.py
"""

from __future__ import annotations

import shutil
import stat
import subprocess
import sys
from pathlib import Path


def _git_dir() -> Path:
    """Resolve the real hooks directory, honoring worktrees and core.hooksPath."""
    try:
        top = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"], text=True
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("ERROR: not inside a git repository.", file=sys.stderr)
        raise SystemExit(1)

    # Respect a custom core.hooksPath if the user configured one.
    try:
        custom = subprocess.check_output(
            ["git", "config", "--get", "core.hooksPath"], text=True
        ).strip()
        if custom:
            p = Path(custom)
            return p if p.is_absolute() else Path(top) / p
    except subprocess.CalledProcessError:
        pass

    git_common = subprocess.check_output(
        ["git", "rev-parse", "--git-common-dir"], text=True
    ).strip()
    common_path = Path(git_common)
    if not common_path.is_absolute():
        common_path = Path(top) / common_path
    return common_path / "hooks"


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    src_dir = repo_root / "tools" / "hooks"
    if not src_dir.is_dir():
        print(f"ERROR: {src_dir} not found.", file=sys.stderr)
        return 1

    hooks_dir = _git_dir()
    hooks_dir.mkdir(parents=True, exist_ok=True)

    installed = []
    for hook in src_dir.iterdir():
        if hook.name.startswith(".") or not hook.is_file():
            continue
        dest = hooks_dir / hook.name
        shutil.copyfile(hook, dest)
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        installed.append(hook.name)

    if not installed:
        print(f"No hooks found in {src_dir}.")
        return 0

    print(f"Installed hooks into {hooks_dir}: {', '.join(sorted(installed))}")
    print("Bypass a hook once with: git push --no-verify")
    return 0


if __name__ == "__main__":
    sys.exit(main())
