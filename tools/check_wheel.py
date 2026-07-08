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

    # The bundled libbpf.so.1 lets eBPF work where the distro libbpf is too old.
    libs = [n for n in names if "libbpf_bundle" in n and n.endswith(".so.1")]
    if not libs:
        print(
            f"FAIL: {whl} does not ship a bundled libbpf.so.1 "
            f"(run tools/fetch_libbpf_bundle.sh)",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {whl} ships {len(objs)} BPF objects and bundled libbpf: "
        f"{sorted(objs)} + {libs}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
