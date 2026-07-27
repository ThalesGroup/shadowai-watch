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

// CO-RE eBPF: command monitoring via sched_process_exec / sched_process_fork.
//
// Compiled once (see build.sh) into execve.bpf.o and relocated against the
// running kernel's BTF at load time by libbpf. No on-host compiler or kernel
// headers are needed — this is what replaces the BCC runtime-compile path.
//
// The struct layout below is mirrored byte-for-byte by ExecEvent in
// shadowai_watch/monitoring/ebpf_execve.py; keep the two in sync.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define EVT_EXEC 0
#define EVT_FORK 1

struct exec_event_t {
    __u32 type;       // EVT_EXEC or EVT_FORK
    __u32 pid;        // EVT_EXEC: the exec'ing pid; EVT_FORK: parent pid
    __u32 ppid;       // EVT_EXEC: parent tgid; EVT_FORK: unused (0)
    __u32 uid;        // EVT_EXEC: uid; EVT_FORK: unused (0)
    __u32 child_pid;  // EVT_FORK: child pid; EVT_EXEC: unused (0)
};

// Shared with nothing — each probe object owns its own tracked_pids map.
// Userspace propagates new children across the three objects (see
// orchestrator._on_ebpf_exec).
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

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    struct exec_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->type = EVT_EXEC;
    e->pid = pid;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->child_pid = 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int handle_fork(struct trace_event_raw_sched_process_fork *ctx)
{
    // The tracepoint runs in the forking thread's context. ctx->parent_pid is
    // that thread's TID, which for a multithreaded process (e.g. Chrome, which
    // spawns child processes from a worker thread, not the main thread) is NOT
    // the process TGID our map is keyed by — so looking it up misses. Use the
    // current task's TGID instead, which is the forking PROCESS. Also try the
    // raw parent_pid as a fallback for the single-threaded case.
    __u32 parent_tgid = bpf_get_current_pid_tgid() >> 32;
    __u32 parent_pid = (__u32)ctx->parent_pid;
    if (!bpf_map_lookup_elem(&tracked_pids, &parent_tgid) &&
        !bpf_map_lookup_elem(&tracked_pids, &parent_pid))
        return 0;

    __u32 child_pid = (__u32)ctx->child_pid;
    __u8 one = 1;
    // Track the child in-kernel so its own execs/forks are captured without a
    // userspace round-trip.
    bpf_map_update_elem(&tracked_pids, &child_pid, &one, BPF_ANY);

    struct exec_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->type = EVT_FORK;
    e->pid = parent_pid;
    e->ppid = 0;
    e->uid = 0;
    e->child_pid = child_pid;

    bpf_ringbuf_submit(e, 0);
    return 0;
}
