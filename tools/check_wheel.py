#!/usr/bin/env python3
"""Confirm the freshly built wheel actually ships the prebuilt BPF objects.

Guards against a packaging regression silently producing a wheel with no
kernel-level backend. Stdlib only. Exit 0 if OK, 1 otherwise.
"""

from __future__ import annotations

import glob
import sys
import zipfile

EXPECTED_OBJECTS = 3  # execve, file, connect


def main() -> int:
    wheels = sorted(glob.glob("dist/*.whl"))
    if not wheels:
        print("ERROR: no wheel found in dist/ (run: make wheel)", file=sys.stderr)
        return 1
    whl = wheels[-1]
    names = zipfile.ZipFile(whl).namelist()
    objs = [n for n in names if n.endswith(".bpf.o")]
    if len(objs) < EXPECTED_OBJECTS:
        print(
            f"FAIL: {whl} ships {len(objs)} BPF objects, expected "
            f">= {EXPECTED_OBJECTS}: {objs}",
            file=sys.stderr,
        )
        return 1
    print(f"OK: {whl} ships {len(objs)} BPF objects: {sorted(objs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
