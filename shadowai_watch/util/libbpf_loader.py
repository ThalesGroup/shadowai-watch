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

"""Minimal ctypes binding to the system ``libbpf.so.1``.

This is the runtime half of shadowai-watch's CO-RE (Compile Once, Run
Everywhere) eBPF backend. The BPF programs are compiled ahead of time into
``shadowai_watch/bpf_obj/*.bpf.o`` (see ``bpf/build.sh``); here we load those
prebuilt objects against the running kernel's BTF and let libbpf relocate them.

Nothing is compiled on the user's host. The only runtime dependency is
``libbpf.so.1`` — already present on Ubuntu 22.04+, Debian 12+, Fedora, and
Amazon Linux 2023, and a one-line ``apt install libbpf1`` elsewhere. This
replaces the old BCC path, which shipped an embedded Clang and recompiled the
programs on every host against ``linux-headers-$(uname -r)`` — the design that
broke whenever the kernel drifted ahead of the distro's BCC package.

The binding covers only the stable slice of the libbpf 1.0+ API we use:
open-from-memory, load, attach-by-section, ring-buffer poll, and hash-map
update/delete. All of these have been part of libbpf's stable ABI since 1.0.
"""

from __future__ import annotations

import ctypes
import logging
import os
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

# Directory holding the prebuilt CO-RE objects shipped in the wheel.
_BPF_OBJ_DIR = Path(__file__).resolve().parent.parent / "bpf_obj"

# Optional directory where a bundled libbpf.so.1 may be shipped/dropped in.
# Lets an operator (or a future wheel) provide a known-good libbpf without
# touching system packages: put libbpf.so.1 here, or point SHADOWAI_WATCH_LIBBPF
# at one.
_BUNDLED_LIB_DIR = Path(__file__).resolve().parent.parent / "libbpf_bundle"

# System sonames to try, newest ABI first. libbpf.so.1 == libbpf >= 1.0.
_LIBBPF_SONAMES = ("libbpf.so.1", "libbpf.so.0", "libbpf.so")

# libbpf 0.x cannot parse BTF_KIND_ENUM64, which every kernel >= ~6.0 emits in
# /sys/kernel/btf/vmlinux. On such kernels a 0.x libbpf fails to load kernel BTF
# ("Unsupported BTF_KIND:19"), so CO-RE cannot work. We therefore require >= 1.0.
_MIN_MAJOR = 1


class LibbpfUnavailable(RuntimeError):
    """Raised when a usable libbpf.so or a prebuilt object cannot be loaded."""


_lib: ctypes.CDLL | None = None


def _libbpf_version(lib: ctypes.CDLL) -> tuple[int, int] | None:
    """Return (major, minor) if the lib exposes version symbols, else None.

    libbpf_major_version() / libbpf_minor_version() exist only in libbpf >= 1.0.
    Their absence is itself the signal that we're looking at an 0.x library.
    """
    try:
        lib.libbpf_major_version.restype = ctypes.c_uint32
        lib.libbpf_minor_version.restype = ctypes.c_uint32
    except AttributeError:
        return None
    return int(lib.libbpf_major_version()), int(lib.libbpf_minor_version())


def _candidate_libbpf_paths() -> list[str]:
    """Ordered list of libbpf paths/sonames to try.

    1. $SHADOWAI_WATCH_LIBBPF  — explicit operator override (path to a .so)
    2. bundled libbpf.so.1     — shipped alongside the package, if present
    3. system sonames          — whatever the distro provides
    """
    candidates: list[str] = []
    override = os.environ.get("SHADOWAI_WATCH_LIBBPF")
    if override:
        candidates.append(override)
    bundled = _BUNDLED_LIB_DIR / "libbpf.so.1"
    if bundled.exists():
        candidates.append(str(bundled))
    candidates.extend(_LIBBPF_SONAMES)
    return candidates


def _load_libbpf() -> ctypes.CDLL:
    """Locate and bind a USABLE libbpf (>= 1.0), caching the handle.

    Prefers, in order: $SHADOWAI_WATCH_LIBBPF, a bundled libbpf.so.1, then
    system sonames. A libbpf that loads but is too old (0.x) is skipped with a
    recorded reason rather than accepted — accepting it yields a cryptic
    kernel-BTF failure later on modern kernels.

    Raises LibbpfUnavailable with an actionable message if none is usable.
    """
    global _lib
    if _lib is not None:
        return _lib
    last_err: str | None = None
    too_old_seen = False
    for path in _candidate_libbpf_paths():
        try:
            lib = ctypes.CDLL(path, use_errno=True)
        except OSError as e:
            last_err = f"{path}: {e}"
            continue
        ver = _libbpf_version(lib)
        if ver is None or ver[0] < _MIN_MAJOR:
            # 0.x (or unversioned) — cannot parse ENUM64 kernel BTF.
            too_old_seen = True
            vtxt = f"{ver[0]}.{ver[1]}" if ver else "0.x"
            last_err = f"{path}: libbpf {vtxt} is too old (need >= 1.0)"
            log.debug("skipping %s: %s", path, last_err)
            continue
        _configure_prototypes(lib)
        _lib = lib
        log.debug("using libbpf %d.%d from %s", ver[0], ver[1], path)
        return lib
    if too_old_seen:
        raise LibbpfUnavailable(
            "the only libbpf found is older than 1.0, which cannot read a "
            "modern kernel's BTF (BTF_KIND_ENUM64), so eBPF/CO-RE cannot work.\n"
            "A compatible libbpf.so.1 is normally bundled with this package; if "
            "you are seeing this, the bundle is missing. Fix with any of:\n"
            "  - reinstall the package (it ships a bundled libbpf.so.1), or\n"
            "  - install libbpf >= 1.0:\n"
            "      Ubuntu 24.04+/Debian 12+: sudo apt-get install libbpf1\n"
            "      Fedora/RHEL:              sudo dnf install libbpf\n"
            "      Ubuntu 22.04 has no libbpf1 in apt — grab the Ubuntu 23.04\n"
            "      (lunar) .deb (libbpf1 1.1.0, glibc 2.28) and dpkg -i it, or\n"
            "  - point SHADOWAI_WATCH_LIBBPF at a libbpf.so.1 >= 1.0.\n"
            f"  (last: {last_err})"
        )
    raise LibbpfUnavailable(
        f"libbpf shared library not found (tried {', '.join(_LIBBPF_SONAMES)}). "
        f"Install it with: sudo apt-get install libbpf1  (or dnf install libbpf). "
        f"Underlying error: {last_err}"
    )


# ring_buffer sample callback: int (*)(void *ctx, void *data, size_t size)
RINGBUF_CALLBACK = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
)


def _configure_prototypes(lib: ctypes.CDLL) -> None:
    """Declare argtypes/restype for every libbpf symbol we call.

    ctypes defaults every argument and return to ``int`` (32-bit), which
    truncates the 64-bit pointers libbpf hands back. Declaring these is not
    optional — without it, object/map/link pointers get silently corrupted on
    64-bit hosts.
    """
    p = ctypes.c_void_p
    i = ctypes.c_int

    lib.bpf_object__open_mem.restype = p
    lib.bpf_object__open_mem.argtypes = [p, ctypes.c_size_t, p]

    lib.bpf_object__load.restype = i
    lib.bpf_object__load.argtypes = [p]

    lib.bpf_object__close.restype = None
    lib.bpf_object__close.argtypes = [p]

    lib.bpf_object__find_program_by_name.restype = p
    lib.bpf_object__find_program_by_name.argtypes = [p, ctypes.c_char_p]

    lib.bpf_object__find_map_by_name.restype = p
    lib.bpf_object__find_map_by_name.argtypes = [p, ctypes.c_char_p]

    lib.bpf_program__attach.restype = p
    lib.bpf_program__attach.argtypes = [p]

    lib.bpf_link__destroy.restype = i
    lib.bpf_link__destroy.argtypes = [p]

    lib.bpf_map__fd.restype = i
    lib.bpf_map__fd.argtypes = [p]

    # Map I/O uses fd-based syscall wrappers (stable since libbpf 0.x).
    lib.bpf_map_update_elem.restype = i
    lib.bpf_map_update_elem.argtypes = [i, p, p, ctypes.c_uint64]

    lib.bpf_map_delete_elem.restype = i
    lib.bpf_map_delete_elem.argtypes = [i, p]

    lib.ring_buffer__new.restype = p
    lib.ring_buffer__new.argtypes = [i, RINGBUF_CALLBACK, p, p]

    lib.ring_buffer__poll.restype = i
    lib.ring_buffer__poll.argtypes = [p, i]

    lib.ring_buffer__free.restype = None
    lib.ring_buffer__free.argtypes = [p]

    # Quiet libbpf's own stderr chatter; we surface failures via return codes.
    _silence_libbpf(lib)


# libbpf's print callback is printf-style: int (*)(level, const char *fmt,
# va_list ap). The message is NOT pre-formatted — fmt still contains %s/%d and
# the arguments live in `ap`. We expand it with libc's vsnprintf; otherwise the
# logs are useless "%s %d" templates that hide the real error.
_PRINT_CALLBACK = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p
)
# Keep a reference so the callback isn't garbage-collected while libbpf holds it.
_kept_print_cb: ctypes.CFUNCTYPE | None = None
_libc: ctypes.CDLL | None = None


def _get_libc() -> ctypes.CDLL | None:
    global _libc
    if _libc is None:
        try:
            _libc = ctypes.CDLL("libc.so.6", use_errno=True)
            # int vsnprintf(char *str, size_t size, const char *fmt, va_list ap)
            _libc.vsnprintf.restype = ctypes.c_int
            _libc.vsnprintf.argtypes = [
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_void_p
            ]
        except (OSError, AttributeError):
            _libc = None
    return _libc


def _silence_libbpf(lib: ctypes.CDLL) -> None:
    global _kept_print_cb
    try:
        lib.libbpf_set_print.restype = ctypes.c_void_p
        lib.libbpf_set_print.argtypes = [_PRINT_CALLBACK]
    except AttributeError:
        return

    def _sink(level, fmt, ap):
        if not fmt:
            return 0
        libc = _get_libc()
        if libc is not None and ap:
            buf = ctypes.create_string_buffer(1024)
            libc.vsnprintf(buf, len(buf), fmt, ap)
            text = buf.value.decode("utf-8", "replace").rstrip()
        else:
            # No libc/va_list — fall back to the raw format string.
            text = fmt.decode("utf-8", "replace").rstrip()
        if text:
            log.debug("libbpf: %s", text)
        return 0

    _kept_print_cb = _PRINT_CALLBACK(_sink)
    lib.libbpf_set_print(_kept_print_cb)


def object_path(name: str) -> Path:
    """Path to a shipped ``<name>.bpf.o`` object."""
    return _BPF_OBJ_DIR / f"{name}.bpf.o"


def is_supported() -> tuple[bool, str]:
    """Return (ok, reason). Cheap, side-effect-free capability check.

    Verifies libbpf is loadable and the kernel exposes BTF (required for CO-RE
    relocation). Does NOT load a program — probes call ``BpfObject.try_load``
    for the authoritative check.
    """
    try:
        _load_libbpf()
    except LibbpfUnavailable as e:
        return False, str(e)
    if not os.path.exists("/sys/kernel/btf/vmlinux"):
        return (
            False,
            "kernel BTF (/sys/kernel/btf/vmlinux) missing; CO-RE needs "
            "CONFIG_DEBUG_INFO_BTF=y. Consider an external BTF from BTFHub.",
        )
    return True, "ok"


class BpfObject:
    """A loaded BPF object: its programs, attachments, and ring buffer.

    Lifecycle: ``open() -> load() -> attach_all() -> open_ringbuf() -> poll()``,
    then ``close()``. All methods raise LibbpfUnavailable on failure so callers
    can degrade gracefully.
    """

    def __init__(self, obj_name: str):
        self._name = obj_name
        self._lib = _load_libbpf()
        self._obj: int | None = None
        self._links: list[int] = []
        self._rb: int | None = None
        self._blob: bytes | None = None  # keep object bytes alive for libbpf
        self._rb_cb = None  # keep ring-buffer callback alive

    # -- load ---------------------------------------------------------------

    def open(self) -> None:
        path = object_path(self._name)
        try:
            self._blob = path.read_bytes()
        except OSError as e:
            raise LibbpfUnavailable(f"cannot read {path}: {e}") from e
        buf = ctypes.create_string_buffer(self._blob, len(self._blob))
        obj = self._lib.bpf_object__open_mem(
            ctypes.cast(buf, ctypes.c_void_p), len(self._blob), None
        )
        if not obj:
            raise LibbpfUnavailable(f"bpf_object__open_mem failed for {self._name}")
        self._obj = obj

    def load(self) -> None:
        """Trigger CO-RE relocation + verifier load against the running kernel."""
        assert self._obj is not None, "open() first"
        rc = self._lib.bpf_object__load(self._obj)
        if rc != 0:
            raise LibbpfUnavailable(
                f"bpf_object__load({self._name}) failed rc={rc} "
                f"errno={ctypes.get_errno()} (need root/CAP_BPF; "
                f"kernel may lack a probed symbol)"
            )

    def attach_all(
        self, prog_names: list[str], optional: tuple[str, ...] | list[str] = ()
    ) -> None:
        """Attach each named program to its SEC()-declared hook.

        Programs named in ``optional`` are attached when the object contains
        them and skipped otherwise, so new Python code keeps working with an
        object built before that program existed.
        """
        assert self._obj is not None
        for pname in list(prog_names) + list(optional):
            prog = self._lib.bpf_object__find_program_by_name(
                self._obj, pname.encode()
            )
            if not prog:
                if pname in optional:
                    log.debug(
                        "optional program %r not in %s (object predates it)",
                        pname, self._name,
                    )
                    continue
                raise LibbpfUnavailable(
                    f"program {pname!r} not found in {self._name}"
                )
            link = self._lib.bpf_program__attach(prog)
            if not link:
                raise LibbpfUnavailable(
                    f"attach {pname!r} failed errno={ctypes.get_errno()}"
                )
            self._links.append(link)

    # -- maps ---------------------------------------------------------------

    def map_fd(self, map_name: str) -> int:
        assert self._obj is not None
        m = self._lib.bpf_object__find_map_by_name(self._obj, map_name.encode())
        if not m:
            raise LibbpfUnavailable(f"map {map_name!r} not found in {self._name}")
        fd = self._lib.bpf_map__fd(m)
        if fd < 0:
            raise LibbpfUnavailable(f"map {map_name!r} has no fd (not loaded?)")
        return fd

    def map_update_u32_u8(self, map_name: str, key: int, value: int = 1) -> None:
        fd = self.map_fd(map_name)
        k = ctypes.c_uint32(key)
        v = ctypes.c_uint8(value)
        rc = self._lib.bpf_map_update_elem(
            fd, ctypes.byref(k), ctypes.byref(v), 0
        )
        if rc != 0:
            log.debug("map_update_elem(%s, %d) rc=%d", map_name, key, rc)

    def map_delete_u32(self, map_name: str, key: int) -> None:
        fd = self.map_fd(map_name)
        k = ctypes.c_uint32(key)
        # ENOENT (key absent) is fine; other errors are logged at debug level.
        self._lib.bpf_map_delete_elem(fd, ctypes.byref(k))

    # -- ring buffer --------------------------------------------------------

    def open_ringbuf(
        self, map_name: str, on_sample: Callable[[bytes], None]
    ) -> None:
        """Create a ring buffer over ``map_name``; ``on_sample`` gets raw bytes."""
        fd = self.map_fd(map_name)

        def _trampoline(_ctx, data, size):
            try:
                on_sample(ctypes.string_at(data, size))
            except Exception:  # never let a Python error unwind into libbpf
                log.warning("ring buffer sample handler failed", exc_info=True)
            return 0

        self._rb_cb = RINGBUF_CALLBACK(_trampoline)
        rb = self._lib.ring_buffer__new(fd, self._rb_cb, None, None)
        if not rb:
            raise LibbpfUnavailable(
                f"ring_buffer__new({map_name}) failed errno={ctypes.get_errno()}"
            )
        self._rb = rb

    def poll(self, timeout_ms: int) -> int:
        """Poll the ring buffer once. Returns events consumed, or <0 on error."""
        if self._rb is None:
            return 0
        return self._lib.ring_buffer__poll(self._rb, timeout_ms)

    # -- teardown -----------------------------------------------------------

    def close(self) -> None:
        if self._rb is not None:
            self._lib.ring_buffer__free(self._rb)
            self._rb = None
        for link in self._links:
            self._lib.bpf_link__destroy(link)
        self._links.clear()
        if self._obj is not None:
            self._lib.bpf_object__close(self._obj)
            self._obj = None
        self._blob = None
        self._rb_cb = None


def try_load(
    obj_name: str, prog_names: list[str], optional: tuple[str, ...] | list[str] = ()
) -> str | None:
    """Open+load+attach+teardown an object, purely to prove it works.

    Returns None on success, or a human-readable reason string on failure.
    Used by each probe's ``is_available()`` — the authoritative check, since
    only a real load exercises CO-RE relocation and the verifier.
    """
    ok, reason = is_supported()
    if not ok:
        return reason
    obj = BpfObject(obj_name)
    try:
        obj.open()
        obj.load()
        obj.attach_all(prog_names, optional)
        return None
    except LibbpfUnavailable as e:
        return str(e)
    finally:
        obj.close()
