// Copyright 2026 Thales
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//  https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// CO-RE eBPF: outbound-connection discovery + tree-internal network monitoring
// via kprobe/kretprobe on tcp_v4_connect / tcp_v6_connect.
//
// Emits an event for every connect from a tracked PID (any destination) AND
// every connect to port 443 from any process (for first-seen LLM discovery).
// Struct mirrored by ConnectEvent in shadowai_watch/discovery/ebpf_connect.py.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

struct connect_event_t {
    __u32 pid;
    __u32 uid;
    __u32 daddr_v4;
    __u16 dport;
    __u8 family;         // AF_INET (2) or AF_INET6 (10)
    __u8 _pad;
    __u8 daddr_v6[16];
};

// Pairs the entry kprobe (which has the sock*) with the ret kprobe (which has
// the success/fail result), keyed by pid_tgid.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, __u64);
} currsock SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u8);
} tracked_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

static __always_inline int entry(struct sock *sk)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u64 skp = (__u64)sk;
    bpf_map_update_elem(&currsock, &id, &skp, BPF_ANY);
    return 0;
}

static __always_inline int ret(int retval, __u8 family)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u64 *skpp = bpf_map_lookup_elem(&currsock, &id);
    if (!skpp)
        return 0;
    if (retval != 0) {
        bpf_map_delete_elem(&currsock, &id);
        return 0;
    }

    struct sock *skp = (struct sock *)*skpp;
    __u16 dport = bpf_ntohs(BPF_CORE_READ(skp, __sk_common.skc_dport));
    __u32 pid = id >> 32;
    __u8 *is_tracked = bpf_map_lookup_elem(&tracked_pids, &pid);

    // Emit for tracked PIDs (any dport) OR any process on 443 (discovery).
    if (is_tracked || dport == 443) {
        struct connect_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            __builtin_memset(e, 0, sizeof(*e));
            e->pid = pid;
            e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
            e->dport = dport;
            e->family = family;
            if (family == 2) {
                e->daddr_v4 = BPF_CORE_READ(skp, __sk_common.skc_daddr);
            } else {
                BPF_CORE_READ_INTO(&e->daddr_v6, skp,
                                   __sk_common.skc_v6_daddr.in6_u.u6_addr8);
            }
            bpf_ringbuf_submit(e, 0);
        }
    }
    bpf_map_delete_elem(&currsock, &id);
    return 0;
}

// Track forked children in-kernel, exactly like execve.bpf.c. Without this,
// a child that connects the instant it is forked (e.g. a Chrome network
// process) races the userspace fork-callback round-trip that would otherwise
// add it to tracked_pids — and its connect is missed. Self-populating the map
// in-kernel closes that window: the child is tracked before it can run.
// Thread creation (clone with CLONE_THREAD) fires sched_process_fork too. A
// thread shares its process's TGID, which is what tracked_pids is keyed by, so
// inserting the thread's TID only leaked one map entry per thread (Chrome and
// Node create many) until the 8,192-entry map filled and new children stopped
// being tracked. tp_btf gives the task_structs, so track new processes only
// (child->pid == child->tgid). Look the parent up by its TGID (the forking
// process; parent is the forking thread), with its TID as a fallback.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
    if (child->pid != child->tgid)
        return 0;
    __u32 parent_tgid = parent->tgid;
    __u32 parent_tid = parent->pid;
    if (!bpf_map_lookup_elem(&tracked_pids, &parent_tgid) &&
        !bpf_map_lookup_elem(&tracked_pids, &parent_tid))
        return 0;
    __u32 child_pid = child->pid;
    __u8 one = 1;
    bpf_map_update_elem(&tracked_pids, &child_pid, &one, BPF_ANY);
    return 0;
}

// Drop a process from tracked_pids when it is gone. Without this the map only
// ever grew (userspace removed just the agent root). sched_process_exit fires
// once per exiting thread; delete the TGID key only when the whole thread
// group is dead (signal->live has already been decremented to 0 when this
// tracepoint fires). A plain "tid == tgid" check would untrack a live process
// when its leader calls pthread_exit, or when a non-leader thread execs
// (de_thread kills the old leader).
SEC("tracepoint/sched/sched_process_exit")
int handle_exit(void *ctx)
{
    // Per thread: drop a connect entry whose kretprobe never ran (e.g.
    // kretprobe maxactive exhausted), so currsock cannot leak either.
    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&currsock, &id);
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_map_delete_elem(&tracked_pids, &tgid);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect_entry, struct sock *sk) { return entry(sk); }

SEC("kretprobe/tcp_v4_connect")
int BPF_KRETPROBE(tcp_v4_connect_ret, int retval) { return ret(retval, 2); }

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect_entry, struct sock *sk) { return entry(sk); }

SEC("kretprobe/tcp_v6_connect")
int BPF_KRETPROBE(tcp_v6_connect_ret, int retval) { return ret(retval, 10); }
