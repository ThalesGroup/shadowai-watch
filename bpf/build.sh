#!/usr/bin/env bash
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

# Compile the CO-RE BPF objects that ship inside the wheel.
#
# Run this ONCE at build/CI time on any machine with clang + libbpf headers +
# bpftool. The resulting *.bpf.o files are portable: libbpf relocates them
# against each user's kernel BTF at load time, so users need NO compiler, NO
# kernel headers, and NO BCC. See docs/EBPF_LIMITATION.md.
#
#   sudo apt-get install clang llvm libbpf-dev bpftool   # Debian/Ubuntu
#   ./bpf/build.sh [--vmlinux auto|kernel|ci|PATH]
#
# Objects are written to shadowai_watch/bpf_obj/ and checked into the repo so
# a plain `pip install` / sdist build does not require the BPF toolchain.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/../shadowai_watch/bpf_obj"
mkdir -p "$OUT"

# Target arch macro for clang (x86 / arm64). Both are little-endian, and CO-RE
# relocates the per-arch struct differences at load, so one object per arch is
# enough; we build for the host arch here.
case "$(uname -m)" in
    x86_64)  ARCH=x86 ;;
    aarch64) ARCH=arm64 ;;
    *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

# vmlinux.h: kernel type definitions, extracted from BTF. Build-time input
# only; NOT shipped and NOT needed at runtime. Choose with --vmlinux MODE (or
# VMLINUX_H_SOURCE=MODE, or `make bpf VMLINUX=MODE`):
#   auto    (default) bpf/vmlinux.h if present, else generate one from this
#           kernel's BTF with bpftool; if that header does not compile with
#           this clang (new kernels can emit constructs older clang rejects
#           under -Werror), fall back to the committed bpf/ci/vmlinux.h with
#           a clear message. Hosts without bpftool/BTF use the CI header.
#   kernel  the local/generated header only; fail if it does not compile.
#   ci      the committed bpf/ci/vmlinux.h (what the CI compile job uses).
#   PATH    a specific vmlinux.h file.
# CO-RE relocates every object against the running kernel's BTF at load
# time, so any header that compiles yields portable objects.
usage() { echo "usage: $0 [--vmlinux auto|kernel|ci|PATH]" >&2; exit 2; }
MODE="${VMLINUX_H_SOURCE:-auto}"
while [ $# -gt 0 ]; do
    case "$1" in
        --vmlinux) [ $# -ge 2 ] || usage; MODE="$2"; shift 2 ;;
        --vmlinux=*) MODE="${1#--vmlinux=}"; shift ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

CLANG="${CLANG:-clang}"
CFLAGS=(-target bpf -g -O2 -Wall -Werror -D__TARGET_ARCH_"$ARCH")

# Compile from a scratch copy: a quoted #include "vmlinux.h" resolves from the
# source file's own directory first, so a stale bpf/vmlinux.h would otherwise
# shadow whichever header was chosen.
BUILD="$HERE/.build"
rm -rf "$BUILD"
mkdir -p "$BUILD/probe"
trap 'rm -rf "$BUILD"' EXIT

kernel_header() {   # print the path of a local/generated header, or fail
    if [ -f "$HERE/vmlinux.h" ]; then
        echo "$HERE/vmlinux.h"
    elif command -v bpftool >/dev/null 2>&1 && [ -r /sys/kernel/btf/vmlinux ]; then
        bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$BUILD/vmlinux.kernel.h" \
            && echo "$BUILD/vmlinux.kernel.h"
    else
        return 1
    fi
}

header_compiles() { # does $1 compile as vmlinux.h with our flags?
    cp "$1" "$BUILD/probe/vmlinux.h"
    printf '%s\n' '#include "vmlinux.h"' '#include <bpf/bpf_helpers.h>' \
        'char LICENSE[] SEC("license") = "GPL";' > "$BUILD/probe/probe.bpf.c"
    "$CLANG" "${CFLAGS[@]}" -I"$BUILD/probe" -c "$BUILD/probe/probe.bpf.c" \
        -o "$BUILD/probe/probe.o" 2> "$BUILD/probe/errors.txt"
}

show_errors() {
    grep -E "error:" "$BUILD/probe/errors.txt" | head -5 | sed "s#$BUILD/probe/##; s/^/    /" >&2
}

CI_H="$HERE/ci/vmlinux.h"
case "$MODE" in
    auto)
        if VMLINUX_H="$(kernel_header)"; then
            if ! header_compiles "$VMLINUX_H"; then
                echo "NOTE: the vmlinux.h for this kernel ($(basename "$VMLINUX_H")," \
                     "$(uname -r)) does not compile with $("$CLANG" --version | head -1):" >&2
                show_errors
                echo "NOTE: falling back to the committed bpf/ci/vmlinux.h." \
                     "Use --vmlinux kernel to insist on the kernel header." >&2
                VMLINUX_H="$CI_H"
            fi
        else
            echo "NOTE: no bpftool or kernel BTF; using the committed bpf/ci/vmlinux.h" >&2
            VMLINUX_H="$CI_H"
        fi ;;
    kernel)
        VMLINUX_H="$(kernel_header)" || {
            echo "ERROR: --vmlinux kernel needs bpf/vmlinux.h, or bpftool + /sys/kernel/btf/vmlinux" >&2
            exit 1; } ;;
    ci)  VMLINUX_H="$CI_H" ;;
    *)   VMLINUX_H="$MODE" ;;
esac
if [ ! -f "$VMLINUX_H" ]; then
    echo "ERROR: vmlinux.h not found: $VMLINUX_H" >&2; exit 1
fi
if ! header_compiles "$VMLINUX_H"; then
    echo "ERROR: $VMLINUX_H does not compile with $("$CLANG" --version | head -1):" >&2
    show_errors
    exit 1
fi
echo "using vmlinux.h: ${VMLINUX_H#"$HERE/"}"
cp "$VMLINUX_H" "$BUILD/vmlinux.h"
cp "$HERE"/*.bpf.c "$BUILD/"

for src in "$HERE"/*.bpf.c; do
    name="$(basename "$src" .bpf.c)"
    obj="$OUT/$name.bpf.o"
    echo "compiling $name.bpf.c -> bpf_obj/$name.bpf.o"
    # -g is REQUIRED: it emits the .BTF section carrying the CO-RE relocations.
    "$CLANG" "${CFLAGS[@]}" -I"$BUILD" -c "$BUILD/$name.bpf.c" -o "$obj.tmp"
    # `bpftool gen object` finalizes/links the object, dropping DWARF debug
    # info while KEEPING the .BTF section CO-RE needs. Shrinks the shipped
    # object from ~1 MB to a few tens of KB. (GNU strip can't parse BPF ELF;
    # llvm-strip -g would also work but isn't always installed.)
    bpftool gen object "$obj" "$obj.tmp"
    rm -f "$obj.tmp"
done

# Record the sha256 of each source so CI / the pre-push hook can detect when a
# .bpf.c was edited without rebuilding its committed .bpf.o. We hash the SOURCE
# (not the object) because CO-RE objects embed the build host's vmlinux.h types,
# so two correct builds on different kernels produce byte-different objects —
# a source hash is the portable, toolchain-free staleness signal.
MANIFEST="$OUT/build_manifest.txt"
{
    echo "# Auto-generated by bpf/build.sh. Do not edit by hand."
    echo "# <sha256>  <source-file>   (verified by tools/verify_bpf_objects.py)"
    for src in "$HERE"/*.bpf.c; do
        ( cd "$HERE" && sha256sum "$(basename "$src")" )
    done
} > "$MANIFEST"

echo "done. objects in $OUT:"
ls -l "$OUT"
