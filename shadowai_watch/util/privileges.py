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

from __future__ import annotations

import errno
import os
import socket
import sys
from dataclasses import dataclass


ETH_P_ALL = 0x0003


@dataclass
class Privileges:
    is_root: bool
    can_read_other_fd: bool
    can_ebpf: bool
    can_net_raw: bool
    ptrace_scope: int

    @classmethod
    def detect(cls) -> Privileges:
        is_root = os.geteuid() == 0

        can_read_other_fd = False
        if is_root:
            can_read_other_fd = True
        else:
            try:
                os.listdir("/proc/1/fd")
                can_read_other_fd = True
            except (PermissionError, FileNotFoundError):
                pass

        ptrace_scope = 1
        try:
            with open("/proc/sys/kernel/yama/ptrace_scope") as f:
                ptrace_scope = int(f.read().strip())
        except (FileNotFoundError, PermissionError, ValueError):
            pass

        can_ebpf = False
        if is_root:
            # CO-RE path: probe that libbpf is present and the execve object
            # actually loads+attaches against this kernel. This is the real
            # gate — it exercises BTF relocation and the verifier, unlike a
            # bare import check.
            try:
                from shadowai_watch.util.libbpf_loader import try_load
                if try_load("execve", ["handle_exec", "handle_fork"]) is None:
                    can_ebpf = True
            except Exception:
                pass

        can_net_raw = False
        try:
            s = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
            )
            s.close()
            can_net_raw = True
        except (PermissionError, OSError) as e:
            if isinstance(e, OSError) and e.errno not in (errno.EPERM, errno.EACCES):
                pass

        return cls(
            is_root=is_root,
            can_read_other_fd=can_read_other_fd,
            can_ebpf=can_ebpf,
            can_net_raw=can_net_raw,
            ptrace_scope=ptrace_scope,
        )

    def print_report(self):
        def status(ok: bool) -> str:
            return "+" if ok else "-"

        print("Capabilities:")
        print(f"  [{status(True)}] /proc/net/tcp scanning (polling backend)")
        print(f"  [{status(self.can_read_other_fd)}] Cross-UID process discovery")
        print(f"  [{status(True)}] Same-UID process monitoring")
        print(f"  [{status(True)}] File monitoring (inotify)")
        print(f"  [{status(self.can_net_raw)}] AF_PACKET socket (SNI backend, requires CAP_NET_RAW)")
        print(f"  [{status(self.can_ebpf)}] eBPF probes (CO-RE via libbpf; requires root/CAP_BPF + kernel BTF)")

        if not self.is_root:
            print("  Note: Running as non-root. Only same-UID agents will be monitored.")
