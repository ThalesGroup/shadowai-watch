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

// CO-RE eBPF: command monitoring via sched_process_exec / sched_process_fork,
// plus sched_process_exit to drop exited processes from tracked_pids.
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
#define EVT_EXIT 2

struct exec_event_t {
    __u32 type;       // EVT_EXEC, EVT_FORK or EVT_EXIT
    __u32 pid;        // EXEC: the exec'ing pid; FORK: parent tgid; EXIT: exited tgid
    __u32 ppid;       // EVT_EXEC: parent tgid; otherwise unused (0)
    __u32 uid;        // EVT_EXEC: uid; otherwise unused (0)
    __u32 child_pid;  // EVT_FORK: child pid; otherwise unused (0)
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
    // Track the child in-kernel so its own execs/forks are captured without a
    // userspace round-trip.
    bpf_map_update_elem(&tracked_pids, &child_pid, &one, BPF_ANY);

    struct exec_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->type = EVT_FORK;
    e->pid = parent_tgid;
    e->ppid = 0;
    e->uid = 0;
    e->child_pid = child_pid;

    bpf_ringbuf_submit(e, 0);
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
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&tracked_pids, &tgid))
        return 0;
    bpf_map_delete_elem(&tracked_pids, &tgid);

    // Tell userspace, so the orchestrator can prune its pid->root cache and
    // the per-probe userspace PID sets.
    struct exec_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    e->type = EVT_EXIT;
    e->pid = tgid;
    e->ppid = 0;
    e->uid = 0;
    e->child_pid = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}
