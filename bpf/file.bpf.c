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

// CO-RE eBPF: filesystem monitoring via syscalls:sys_enter_openat & friends.
//
// Emits an event per openat/openat2/unlinkat/renameat/renameat2/mkdirat whose
// calling PID is in tracked_pids. openat flags travel to userspace, which
// classifies read vs write and drops stdlib/import noise. Path is read from
// the user-supplied pointer; the syscall argument order comes from the generic
// sys_enter tracepoint (args[6]), so no per-syscall struct is needed.
//
// Struct mirrored by FileEvent in shadowai_watch/monitoring/ebpf_file.py.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define OP_OPEN   1
#define OP_UNLINK 2
#define OP_RENAME 3
#define OP_MKDIR  4

struct file_event_t {
    __u32 pid;
    __u32 uid;
    __u32 op;      // one of the OP_* constants
    __s32 flags;   // openat flags; 0 for other ops
    char filename[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u8);
} tracked_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

static __always_inline int emit(__u32 op, __s32 flags, const char *filename)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&tracked_pids, &pid))
        return 0;

    struct file_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->pid = pid;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->op = op;
    e->flags = flags;
    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// Generic sys_enter argument slots (x86_64/aarch64 syscall ABI order):
//   openat(dfd, filename, flags, mode)     -> args[1]=filename, args[2]=flags
//   openat2(dfd, filename, how, size)      -> args[1]=filename, args[2]=how
//   unlinkat(dfd, pathname, flag)          -> args[1]=pathname
//   renameat2(olddfd, old, newdfd, new, .) -> args[3]=newname
//   renameat(olddfd, old, newdfd, new)     -> args[3]=newname
//   mkdirat(dfd, pathname, mode)           -> args[1]=pathname

// Track forked children in-kernel, exactly like execve.bpf.c. Without this, a
// child that opens/writes a file the instant it is forked races the userspace
// fork-callback round-trip that would otherwise add it to tracked_pids.
// Self-populating the map in-kernel closes that window.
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
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (BPF_CORE_READ(task, signal, live.counter) != 0)
        return 0;
    __u32 tgid = bpf_get_current_pid_tgid() >> 32;
    bpf_map_delete_elem(&tracked_pids, &tgid);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    return emit(OP_OPEN, (__s32)ctx->args[2], (const char *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_openat2(struct trace_event_raw_sys_enter *ctx)
{
    // openat2 passes its flags inside struct open_how (args[2]), not as an
    // argument. Its first member is __u64 flags (stable UAPI layout), so read
    // just that from user memory; sending 0 made every openat2 write look like
    // a read. Open flags fit in 32 bits (openat2 rejects unknown upper bits).
    // If the read fails, flags stays 0 (classified as a read, as before).
    __u64 flags = 0;
    const void *how = (const void *)ctx->args[2];
    if (how)
        bpf_probe_read_user(&flags, sizeof(flags), how);
    return emit(OP_OPEN, (__s32)flags, (const char *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    return emit(OP_UNLINK, 0, (const char *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx)
{
    return emit(OP_RENAME, 0, (const char *)ctx->args[3]);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int handle_renameat(struct trace_event_raw_sys_enter *ctx)
{
    return emit(OP_RENAME, 0, (const char *)ctx->args[3]);
}

SEC("tracepoint/syscalls/sys_enter_mkdirat")
int handle_mkdirat(struct trace_event_raw_sys_enter *ctx)
{
    return emit(OP_MKDIR, 0, (const char *)ctx->args[1]);
}
