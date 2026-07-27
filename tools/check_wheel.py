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
