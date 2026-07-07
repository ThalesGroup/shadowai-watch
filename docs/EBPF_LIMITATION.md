# eBPF backend: kernel/BCC compatibility problem

## Symptom

Running `shadowai-watch watch --mode auto` (or any mode that requests the
eBPF backend) on some Linux hosts produces a large volume of C compiler
warnings and errors, followed by an "eBPF backend unavailable" message.
The tool falls back to `/proc`-based polling and continues to run, but
kernel-level monitoring is disabled.

Example excerpt from the terminal:

```
include/linux/bpf.h:384:10: error: invalid application of 'sizeof' to
  an incomplete type 'struct bpf_wq'
include/linux/bpf.h:1036:7: error: use of undeclared identifier 'BPF_LOAD_ACQ'
include/linux/bpf.h:1037:7: error: use of undeclared identifier 'BPF_STORE_REL'
/virtual/main.c:42:37: error: no member named 'filename' in
  'struct tracepoint__sched__sched_process_exec'
```

## What the eBPF backend does when it works

When available, the eBPF backend gives shadowai-watch kernel-level
visibility that `/proc` polling cannot provide:

- **Every `exec()`** in a tracked process tree, including short-lived
  subprocesses that begin and exit between poll intervals.
- **Every `openat()`, `unlinkat()`, `renameat()`, and `mkdirat()`** by a
  tracked PID — reads and writes, anywhere on the filesystem, not just
  under the agent's working-directory subtree.
- **Every outbound `connect()`** from a tracked PID — to any destination,
  including localhost and RFC1918 addresses, including flows that open
  and close entirely within a single poll interval.

When the eBPF backend is unavailable, the tool still works, but with
these limitations:

- Command monitoring becomes poll-based and can miss short-lived children.
- File monitoring is inotify-only, bounded to the agent's watched CWD
  subtree, and does not cover reads.
- Network monitoring captures only `ESTABLISHED` sockets seen at scan
  time — sub-poll flows to localhost or ports that reply quickly are not
  observed.

## The root cause

shadowai-watch's eBPF backend is currently implemented on top of **BCC**
(the BPF Compiler Collection). BCC's model is that BPF programs are
distributed as C source and compiled **on the user's host, at run time**,
against the currently-running kernel's headers, by a Clang embedded in
`libbcc`.

This means three moving parts must remain compatible for eBPF to work:

1. The kernel version.
2. The `linux-headers-<kernel-version>` package matching that kernel.
3. The `libbpfcc` / `bpfcc-tools` / `python3-bpfcc` packages, which
   include the embedded Clang and BCC's C helpers.

When any of the three drifts ahead of the others, BCC's runtime
compilation fails. Concretely: the kernel introduces new structs, new
identifiers, or new tracepoint field layouts; BCC ships a fixed set of
helper headers and a fixed Clang; if the kernel is newer than BCC
expects, the compilation targets identifiers BCC does not know
(`struct bpf_wq`, `BPF_LOAD_ACQ`, `BPF_STORE_REL`) and the build fails.

The specific failure observed on this host:

| Component | Version                       | Source                           |
|-----------|-------------------------------|----------------------------------|
| Kernel    | 6.17.0-1009-aws               | AWS kernel package for Ubuntu 24.04 |
| BCC       | 0.29.1                        | Ubuntu 24.04 `noble/main`        |
| libbpf    | 1.3.0                         | Ubuntu 24.04 `noble/main`        |
| Clang (in libbcc) | 18.1.3                | bundled with `libbpfcc`          |

BCC 0.29.1 was released against kernel ~6.6-6.8. Kernel 6.17 added
concepts (`bpf_wq`, load-acquire / store-release BPF instructions,
struct-field renames on some tracepoints) that BCC 0.29.1 does not
recognize. `apt-cache policy bpfcc-tools` reports **no newer BCC
available in the Ubuntu 24.04 archives** — the version in `noble/main`
is the only candidate.

The mismatch is therefore not a shadowai-watch bug. It is a consequence
of BCC's design (run-time compilation against arbitrary user kernels)
meeting the reality of distro packaging (BCC is frozen at whatever
version was current when the distro released, while kernels continue to
advance).

## Where this fails and where it works

The BCC path is expected to work when the operator has installed a BCC
package whose bundled Clang and helper headers were released for a
kernel version close to the running one — typically a distro's default
kernel on the distro's default BCC. It is expected to break on:

- Very recent kernels (backported to older distros via `-hwe`, cloud
  kernel packages, or manual upgrade) paired with the distro's stock BCC.
- Rolling-release distros where the kernel advances faster than BCC.
- Custom-built kernels with structs BCC has not been updated to know
  about.
- Any environment where the `linux-headers-$(uname -r)` package is
  missing or does not match the running kernel.

## Status: FIXED (CO-RE migration implemented)

The BCC runtime-compilation backend described below has been **replaced by
the CO-RE + libbpf design** documented in "Recommended solution". Verified
working on the exact failing host (kernel 6.17.0-1009-aws) where BCC could
not compile: discovery, command, and file events are captured through eBPF
end-to-end.

## What is currently in the tree

- `bpf/*.bpf.c` + `bpf/build.sh` — CO-RE BPF sources, compiled **once** into
  `shadowai_watch/bpf_obj/*.bpf.o` (checked in; shipped in the wheel).
- `shadowai_watch/util/libbpf_loader.py` — ctypes binding to the system
  `libbpf.so.1`; opens the prebuilt object, triggers CO-RE relocation at
  load, attaches programs, and drives a ring buffer. No compiler, no kernel
  headers, no BCC on the user's host.
- `shadowai_watch/discovery/ebpf_connect.py` — CO-RE outbound `connect()`
  probe, used both for discovery and for tree-internal network monitoring.
- `shadowai_watch/monitoring/ebpf_execve.py` — CO-RE exec/fork probe.
- `shadowai_watch/monitoring/ebpf_file.py` — CO-RE openat/unlinkat/
  renameat/mkdirat probe.
- Each has an `is_available()` method that actually loads-and-attaches the
  prebuilt object against the running kernel (via `libbpf_loader.try_load`);
  the CLI checks these before enabling the backend.
- When `is_available()` returns `False`, the tool prints a short NOTE
  and continues with `/proc` polling. The failure is non-fatal.

`docs/DASHBOARD_PROTOCOL.md` documents the event schema the eBPF path
would emit if it were running (`file_accessed`, `file_modified` with
extended operations, `network_connection` with `source: "ebpf"`). Those
events currently only appear when eBPF is running successfully.

## Recommended solution: CO-RE + libbpf, precompiled and shipped in the wheel

The root cause is BCC's design: **compile the BPF program on the user's
host, at run time, against that host's kernel headers.** The fix is to
stop doing that. Compile the BPF program **once, at our build time**,
into a portable object, and relocate it against each user's kernel **at
load time** using the type information the kernel already carries. This
is **CO-RE — Compile Once, Run Everywhere** — and it is the same
migration bpftrace, Cilium/Tetragon, Parca, and most modern BPF tooling
made away from BCC for exactly this reason.

### Why CO-RE eliminates the mismatch

The three moving parts that must currently stay in lockstep collapse to
one that is already guaranteed:

| BCC (today) | CO-RE (proposed) |
|-------------|------------------|
| kernel headers `linux-headers-$(uname -r)` on the user's host | **not needed** — types come from kernel BTF |
| embedded Clang in `libbcc`, run on the user's host | **not needed** — we compile once in CI |
| BCC version must know the user's kernel | **not needed** — `libbpf` relocates field offsets at load |

CO-RE works because the running kernel exports its own type layout at
`/sys/kernel/btf/vmlinux` (present whenever `CONFIG_DEBUG_INFO_BTF=y`).
Our prebuilt object carries BTF relocations that `libbpf` resolves
against *that* file when it loads — so a struct-field rename or a new
`struct bpf_wq` in kernel 6.17 is handled by relocation, not by
recompilation. The kernel-6.17-vs-BCC-0.29.1 failure in this document
simply cannot occur, because nothing is compiled on the target host.

**Confirmed available on the failing host (6.17.0-1009-aws):**

```
/sys/kernel/btf/vmlinux           present (6.9 MB)
CONFIG_DEBUG_INFO_BTF=y           yes
libbpf.so.1 (1.3.0)               already installed
syscalls:sys_enter_openat         present   sched:sched_process_exec present
```

Every prerequisite for CO-RE is already satisfied on the exact host
where BCC breaks.

### Architecture

1. **Author the probes as `*.bpf.c`** (one file per probe:
   `execve.bpf.c`, `file.bpf.c`, `connect.bpf.c`). These are close ports
   of the C already embedded in `ebpf_execve.py`, `ebpf_file.py`, and
   `ebpf_connect.py` — the BPF logic barely changes; only the build and
   load path does. Use `BPF_MAP_TYPE_RINGBUF` instead of perf buffers
   (simpler, lower overhead, single consumer).

2. **Build once in CI**, per little-endian object (a single `bpfel`
   object covers both x86_64 and aarch64; both are little-endian, and
   CO-RE relocates the per-arch struct differences at load):

   ```
   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
   clang -target bpf -g -O2 -D__TARGET_ARCH_x86 -c execve.bpf.c -o execve.bpf.o
   # -g is required: it emits the BTF that carries the relocations
   ```

   Check the resulting `*.bpf.o` files into the wheel as package data
   (they are a few KB each). **The user never sees clang, headers, or
   BCC.**

3. **Load at run time with `libbpf`, from pure Python via `ctypes`.**
   No compiled extension in our wheel — we bind to the system
   `libbpf.so.1`, which is already present on modern distros (and is a
   one-line `apt install libbpf1` / `dnf install libbpf` otherwise). The
   loader needs only a small, stable slice of the libbpf API:

   ```python
   lib = ctypes.CDLL("libbpf.so.1")
   obj = lib.bpf_object__open_mem(buf, len(buf), None)   # embedded .bpf.o bytes
   lib.bpf_object__load(obj)                              # <-- CO-RE relocation happens here
   lib.bpf_program__attach(prog)                          # attach each tracepoint/kprobe
   rb = lib.ring_buffer__new(map_fd, callback, None, None)
   lib.ring_buffer__poll(rb, 100)                         # drives the existing _poll_loop
   ```

   Keeping tracked PIDs in sync stays identical in spirit —
   `bpf_map_update_elem` / `bpf_map_delete_elem` replace the
   `self._bpf["tracked_pids"][key] = val` BCC idiom. The public probe
   interface (`is_available()`, `start()`, `stop()`, `add_pid()`,
   `remove_pid()`, callbacks) does not change, so `orchestrator.py` and
   `cli.py` are untouched.

Preferred implementation: put this ctypes plumbing in one new module
(`shadowai_watch/util/libbpf_loader.py`) and have the three probe classes
call it, so the libbpf surface lives in exactly one place.

### The "easy to install" story

The goal is `pip install shadowai-watch` giving kernel-level monitoring
with **no build toolchain on the user's machine**:

- The wheel is **pure Python plus a few `*.bpf.o` data files** — no
  manylinux compiled extension, no clang, no `linux-headers`, no
  `python3-bpfcc`. Building the `.o` is a CI concern, not a user concern.
- The only runtime dependency is `libbpf.so.1`, which ships by default
  on Ubuntu 22.04+/24.04, Debian 12+, Fedora, and Amazon Linux 2023, and
  is `apt install libbpf1` elsewhere. `is_available()` should detect its
  absence and print exactly that one command.
- Root (or `CAP_BPF` + `CAP_PERFMON`, and `CAP_NET_ADMIN` for the connect
  kprobe) is still required to load BPF — unchanged from today.

Compared to the current instruction (`apt-get install bpfcc-tools
python3-bpfcc linux-headers-$(uname -r)` — the very combination that
drifts and breaks), this is one optional library that is usually already
there.

### Graceful capability ladder (for the minority without BTF)

CO-RE needs BTF. That covers the vast majority of running kernels
(mainline since 5.4; default on Ubuntu 20.04-hwe+, RHEL 8.2+, Debian 11+).
For older or BTF-less kernels — and to keep the tool honest about depth
— `is_available()` should fall through a ladder rather than dropping
straight to `/proc` polling:

1. **CO-RE eBPF** (best): every exec, every file op (read + write, whole
   filesystem), every connect (any destination), at any process-tree
   depth. Full depth on agentic processes.
2. **BTF sysfs generation**: if `/sys/kernel/btf/vmlinux` is missing but
   the kernel is otherwise capable, `libbpf` can consume an external BTF
   from the BTFHub archive — an optional download, not a build step.
3. **Netlink process connector** (`CONFIG_PROC_EVENTS=y`, confirmed on
   this host): header-free, no-compile exec/fork/exit stream over a
   netlink socket. Gives the **full-depth, no-gap process tree** that
   `/proc` polling misses, with zero eBPF. This is the single highest-
   value non-eBPF upgrade and works almost everywhere.
4. **fanotify** (`CONFIG_FANOTIFY=y` with `FAN_MARK_FILESYSTEM`,
   confirmed): whole-filesystem read+write file monitoring — far beyond
   inotify's bounded CWD subtree — when eBPF is unavailable.
5. **`/proc` polling + inotify** (today's floor): last resort, with the
   existing NOTE about sub-poll blind spots.

Each rung should announce which level is active so the operator knows the
depth they are getting, instead of a silent downgrade.

### Migration summary

- Add `bpf/*.bpf.c` sources and a CI step that emits `*.bpf.o` into
  package data.
- Add `shadowai_watch/util/libbpf_loader.py` (ctypes → `libbpf.so.1`).
- Rewrite the three probes' `is_available()`/`start()` internals to load
  the prebuilt object; keep their public methods identical.
- Delete the embedded-C-string + BCC import path.
- Add the netlink-connector and fanotify fallbacks as intermediate rungs.
- Update install docs: drop `bpfcc-tools`/`linux-headers`, add the
  optional `libbpf1`.

The result: kernel-level depth on modern kernels with a plain
`pip install`, a truthful fallback ladder on the rest, and none of the
runtime-compilation fragility this document describes.

## Scope

This document describes the compatibility problem and the recommended
CO-RE/libbpf fix above.
