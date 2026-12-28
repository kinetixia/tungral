// SPDX-License-Identifier: MIT OR GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 6);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

// The loader checks the BTF argument count. Preserve the previous program's result.
static __always_inline int record(__u32 key, int prior)
{
    __u64 *count = bpf_map_lookup_elem(&counts, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
    return prior;
}

SEC("lsm/file_open")
int files(__u64 *ctx) { return record(0, ctx[1]); }

SEC("lsm/socket_post_create")
int sockets(__u64 *ctx) { return record(1, ctx[5]); }

SEC("lsm/bpf")
int bpf3(__u64 *ctx) { return record(2, ctx[3]); }

SEC("lsm/bpf")
int bpf4(__u64 *ctx) { return record(2, ctx[4]); }

SEC("lsm/ptrace_access_check")
int trace(__u64 *ctx) { return record(3, ctx[2]); }

SEC("lsm/sb_mount")
int mounts(__u64 *ctx) { return record(4, ctx[5]); }

SEC("lsm/kernel_read_file")
int kernel_files(__u64 *ctx) { return record(5, ctx[3]); }

char LICENSE[] SEC("license") = "Dual MIT/GPL";
