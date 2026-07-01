from __future__ import annotations

import ctypes
import logging
import threading
from typing import Callable

from shadowai_watch.discovery.base import DiscoveryBackend
from shadowai_watch.discovery.dns_resolver import DnsResolver
from shadowai_watch.discovery.vendors import VendorStore
from shadowai_watch.models import ProcessInfo
from shadowai_watch.util.proc_helpers import read_cmdline, read_process_info, walk_to_root_agent

log = logging.getLogger(__name__)

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <net/sock.h>
#include <bcc/proto.h>

struct connect_event_t {
    u32 pid;
    u32 uid;
    u32 daddr_v4;
    u16 dport;
    u8 family;
    unsigned __int128 daddr_v6;
};

BPF_HASH(currsock, u64, struct sock *);
BPF_PERF_OUTPUT(connect_events);

int kprobe__tcp_v4_connect(struct pt_regs *ctx, struct sock *sk) {
    u64 id = bpf_get_current_pid_tgid();
    currsock.update(&id, &sk);
    return 0;
}

int kretprobe__tcp_v4_connect(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    u64 id = bpf_get_current_pid_tgid();
    struct sock **skpp = currsock.lookup(&id);
    if (skpp == 0) return 0;

    if (ret != 0) {
        currsock.delete(&id);
        return 0;
    }

    struct sock *skp = *skpp;
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &skp->__sk_common.skc_dport);
    dport = ntohs(dport);

    if (dport != 443) {
        currsock.delete(&id);
        return 0;
    }

    struct connect_event_t event = {};
    event.pid = id >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.dport = dport;
    event.family = 2;  // AF_INET
    bpf_probe_read_kernel(&event.daddr_v4, sizeof(event.daddr_v4),
                          &skp->__sk_common.skc_daddr);

    connect_events.perf_submit(ctx, &event, sizeof(event));
    currsock.delete(&id);
    return 0;
}

int kprobe__tcp_v6_connect(struct pt_regs *ctx, struct sock *sk) {
    u64 id = bpf_get_current_pid_tgid();
    currsock.update(&id, &sk);
    return 0;
}

int kretprobe__tcp_v6_connect(struct pt_regs *ctx) {
    int ret = PT_REGS_RC(ctx);
    u64 id = bpf_get_current_pid_tgid();
    struct sock **skpp = currsock.lookup(&id);
    if (skpp == 0) return 0;

    if (ret != 0) {
        currsock.delete(&id);
        return 0;
    }

    struct sock *skp = *skpp;
    u16 dport = 0;
    bpf_probe_read_kernel(&dport, sizeof(dport), &skp->__sk_common.skc_dport);
    dport = ntohs(dport);

    if (dport != 443) {
        currsock.delete(&id);
        return 0;
    }

    struct connect_event_t event = {};
    event.pid = id >> 32;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.dport = dport;
    event.family = 10;  // AF_INET6
    bpf_probe_read_kernel(&event.daddr_v6, sizeof(event.daddr_v6),
                          &skp->__sk_common.skc_v6_daddr);

    connect_events.perf_submit(ctx, &event, sizeof(event));
    currsock.delete(&id);
    return 0;
}
"""


class EbpfConnectProbe:
    """eBPF-based discovery: intercepts tcp_v4_connect/tcp_v6_connect syscalls."""

    def __init__(self, dns_resolver: DnsResolver, vendors: VendorStore | None = None):
        self._dns = dns_resolver
        self._vendors = vendors
        self._bpf = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._callback: Callable[[ProcessInfo, str, str], None] | None = None
        self._seen_agents: set[tuple[int, int]] = set()

    def is_available(self) -> bool:
        """Probe that the real BPF program can compile AND load.

        Importing `bcc` and loading a trivial getpid kprobe both succeed on
        configurations where the *actual* program — which pulls in
        <net/sock.h> for `struct sock` — fails to compile against a
        mismatched kernel-headers / BCC pair. So we compile the real
        program (cheap; ~1 s) and tear it down before returning.
        """
        try:
            from bcc import BPF
        except ImportError:
            return False
        try:
            b = BPF(text=BPF_PROGRAM)
            b.cleanup()
            return True
        except Exception as e:
            log.debug("BCC compile/load probe failed: %s", e)
            return False

    def start(self, on_agent_found: Callable[[ProcessInfo, str, str], None]) -> None:
        from bcc import BPF

        self._callback = on_agent_found
        self._bpf = BPF(text=BPF_PROGRAM)
        self._bpf["connect_events"].open_perf_buffer(self._handle_event)

        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        log.info("eBPF connect probe started")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._bpf:
            self._bpf.cleanup()
            self._bpf = None

    def scan_once(self) -> list[tuple[ProcessInfo, str, str]]:
        return []

    def _poll_loop(self):
        while not self._stop.is_set():
            try:
                self._bpf.perf_buffer_poll(timeout=100)
            except Exception as e:
                log.error("eBPF poll error: %s", e)
                break

    def _handle_event(self, cpu, data, size):
        import socket
        import struct

        event = self._bpf["connect_events"].event(data)

        if event.family == 2:  # AF_INET
            ip_bytes = struct.pack("!I", event.daddr_v4)
            ip_str = socket.inet_ntoa(ip_bytes)
        elif event.family == 10:  # AF_INET6
            ip_bytes = event.daddr_v6.to_bytes(16, byteorder="big")
            ip_str = socket.inet_ntop(socket.AF_INET6, ip_bytes)
        else:
            return

        result = self._dns.lookup(ip_str)
        if result is None:
            return

        provider, domain = result
        pid = event.pid

        root_pid = walk_to_root_agent(pid)
        proc_info = read_process_info(root_pid)
        if proc_info is None:
            return

        if proc_info.identity in self._seen_agents:
            return

        if self._vendors is not None:
            if self._vendors.is_ignored(domain):
                return
            match = self._vendors.match_known(
                domain, proc_info.cmdline or read_cmdline(pid) or []
            )
            if match is None:
                return
            provider = match.name

        self._seen_agents.add(proc_info.identity)
        log.info(
            "eBPF: discovered agent PID %d (%s) -> %s (%s)",
            root_pid, " ".join(proc_info.cmdline[:3]), domain, provider,
        )

        if self._callback:
            self._callback(proc_info, provider, domain)

    def forget_agent(self, identity: tuple[int, int]):
        self._seen_agents.discard(identity)
