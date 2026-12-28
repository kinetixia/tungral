// SPDX-License-Identifier: MPL-2.0 OR GPL-2.0-only
#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include "policy.h"

// Linux internal access mode from include/linux/ptrace.h, distinct from READ.
#define PTRACE_MODE_ATTACH 0x02

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, COUNTER_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, __u32);
} policy SEC(".maps");

static __always_inline void count(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&counts, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

// Only the low 32 bits identify the caller's real UID. Never override a denial.
static __always_inline int restrict_operation(int prior, __u32 denied)
{
    if (prior || (__u32)bpf_get_current_uid_gid() == 0)
        return prior;
    __u32 key = 0;
    const __u32 *mode = bpf_map_lookup_elem(&policy, &key);
    if (mode && *mode == ENFORCE) {
        count(denied);
        return -EPERM;
    }
    return prior;
}

SEC("lsm/file_open")
int files(__u64 *ctx)
{
    count(CNT_FILE_OPEN);
    return ctx[1];
}

SEC("lsm/socket_post_create")
int sockets(__u64 *ctx)
{
    count(CNT_SOCKET_CREATE);
    return ctx[5];
}

static __always_inline int check_bpf(int cmd, int prior)
{
    count(CNT_BPF_CALL);
    return cmd == BPF_PROG_LOAD ? restrict_operation(prior, CNT_DENIED_LOAD) : prior;
}

// The loader selects the variant matching the kernel's BTF argument count.
SEC("lsm/bpf")
int bpf3(__u64 *ctx) { return check_bpf(ctx[0], ctx[3]); }

SEC("lsm/bpf")
int bpf4(__u64 *ctx) { return check_bpf(ctx[0], ctx[4]); }

SEC("lsm/ptrace_access_check")
int trace(__u64 *ctx)
{
    count(CNT_PTRACE_CHECK);
    int prior = ctx[2];
    return (ctx[1] & PTRACE_MODE_ATTACH) ? restrict_operation(prior, CNT_DENIED_ATTACH) : prior;
}

SEC("lsm/sb_mount")
int mounts(__u64 *ctx)
{
    count(CNT_SB_MOUNT);
    return ctx[5];
}

SEC("lsm/kernel_read_file")
int kernel_files(__u64 *ctx)
{
    count(CNT_KERNEL_READ);
    return ctx[3];
}

char LICENSE[] SEC("license") = "GPL";
