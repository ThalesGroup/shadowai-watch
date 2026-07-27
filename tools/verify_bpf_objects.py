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

"""Verify the committed CO-RE BPF objects are in sync with their sources.

The compiled ``shadowai_watch/bpf_obj/*.bpf.o`` are checked into the repo and
shipped in the wheel, so a plain ``pip install`` needs no BPF toolchain. The
risk that creates: someone edits a ``bpf/*.bpf.c`` and forgets to re-run
``bpf/build.sh`` and commit the regenerated object. This script catches that.

It is deliberately zero-dependency (stdlib only) and requires NO compiler, so
it runs anywhere — the pre-push hook, CI, or a contributor's laptop.

Checks, per BPF source:
  1. a compiled object exists and is non-trivial (guards truncated artifacts),
  2. the source's sha256 matches the manifest recorded at build time.

A mismatch in (2) means the source changed since the object was last built:
re-run ``bpf/build.sh`` and commit both the object and the manifest.

Exit code 0 if everything is in sync, 1 otherwise.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BPF_SRC_DIR = REPO_ROOT / "bpf"
OBJ_DIR = REPO_ROOT / "shadowai_watch" / "bpf_obj"
MANIFEST = OBJ_DIR / "build_manifest.txt"

# A stripped CO-RE object is a few KB; anything smaller is a broken artifact.
MIN_OBJECT_BYTES = 1024


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _parse_manifest(text: str) -> dict[str, str]:
    """Return {source_filename: sha256} from a `sha256  filename` manifest."""
    hashes: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        digest, name = parts
        hashes[name] = digest
    return hashes


def main() -> int:
    errors: list[str] = []

    sources = sorted(BPF_SRC_DIR.glob("*.bpf.c"))
    if not sources:
        print(f"ERROR: no BPF sources found under {BPF_SRC_DIR}", file=sys.stderr)
        return 1

    if not MANIFEST.exists():
        print(
            f"ERROR: build manifest missing: {MANIFEST}\n"
            f"  Run: ./bpf/build.sh   (then commit shadowai_watch/bpf_obj/)",
            file=sys.stderr,
        )
        return 1

    manifest = _parse_manifest(MANIFEST.read_text())

    for src in sources:
        name = src.name  # e.g. execve.bpf.c
        obj = OBJ_DIR / f"{src.name[:-len('.bpf.c')]}.bpf.o"

        # 1. object present and non-trivial
        if not obj.exists():
            errors.append(
                f"{name}: compiled object {obj.relative_to(REPO_ROOT)} is missing"
            )
        elif obj.stat().st_size < MIN_OBJECT_BYTES:
            errors.append(
                f"{name}: {obj.relative_to(REPO_ROOT)} is only "
                f"{obj.stat().st_size} bytes (looks truncated/broken)"
            )

        # 2. source hash matches the manifest
        expected = manifest.get(name)
        if expected is None:
            errors.append(f"{name}: not present in build manifest")
        else:
            actual = _sha256(src)
            if actual != expected:
                errors.append(
                    f"{name}: source changed since last build "
                    f"(manifest {expected[:12]}…, source {actual[:12]}…)"
                )

    # Flag orphan manifest entries (a source was deleted but not rebuilt).
    source_names = {s.name for s in sources}
    for name in manifest:
        if name not in source_names:
            errors.append(f"{name}: in manifest but source file is gone")

    if errors:
        print("BPF object verification FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(
            "\nFix: re-run ./bpf/build.sh (needs clang + libbpf-dev + bpftool),\n"
            "then commit shadowai_watch/bpf_obj/ (objects + build_manifest.txt).",
            file=sys.stderr,
        )
        return 1

    print(f"BPF objects in sync with sources ({len(sources)} checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
