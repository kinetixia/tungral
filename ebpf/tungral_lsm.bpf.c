// SPDX-License-Identifier: MPL-2.0 OR GPL-2.0-only
#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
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

// Check both the executable and the system service context in the initial namespaces.
struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode {
    unsigned long i_ino;
    __u16 i_mode;
    struct { __u32 val; } i_uid;
    struct super_block *i_sb;
} __attribute__((preserve_access_index));
struct path { void *mnt; void *dentry; } __attribute__((preserve_access_index));
struct file { struct path f_path; struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; } __attribute__((preserve_access_index));
struct kernfs_node { struct kernfs_node *parent; const char *name; } __attribute__((preserve_access_index));
// Linux 6.15 renamed the parent field. CO-RE ignores the suffix and matches the running kernel.
struct kernfs_node___renamed { struct kernfs_node *__parent; } __attribute__((preserve_access_index));
struct cgroup { int level; struct kernfs_node *kn; } __attribute__((preserve_access_index));
struct css_set { struct cgroup *dfl_cgrp; } __attribute__((preserve_access_index));
struct task_struct {
    struct mm_struct *mm;
    int tgid;
    struct task_struct *real_parent;
    struct css_set *cgroups;
} __attribute__((preserve_access_index));

static __always_inline struct kernfs_node *parent_node(struct kernfs_node *kn)
{
    struct kernfs_node___renamed *renamed = (void *)kn;
    if (bpf_core_field_exists(renamed->__parent))
        return BPF_CORE_READ(renamed, __parent);
    return BPF_CORE_READ(kn, parent);
}

static __always_inline int monitor_service(struct task_struct *task)
{
    if (BPF_CORE_READ(task, real_parent, tgid) != 1)
        return 0;
    struct cgroup *group = BPF_CORE_READ(task, cgroups, dfl_cgrp);
    if (!group || BPF_CORE_READ(group, level) != 2)
        return 0;
    struct kernfs_node *kn = BPF_CORE_READ(group, kn);
    char name[32] = {};
    if (bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(kn, name)) <= 0 ||
        bpf_strncmp(name, sizeof("tungral-lsm.service"), "tungral-lsm.service"))
        return 0;
    return bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(parent_node(kn), name)) > 0 &&
           bpf_strncmp(name, sizeof("system.slice"), "system.slice") == 0;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, TRUSTED_COUNT);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct identity);
} loaders SEC(".maps");

static __always_inline int trusted(void)
{
    struct task_struct *task = bpf_get_current_task_btf();
    struct inode *inode = BPF_CORE_READ(task, mm, exe_file, f_inode);
    __u32 uid, dev;
    __u16 mode;
    unsigned long ino;
    if (!inode || BPF_CORE_READ_INTO(&uid, inode, i_uid.val) || uid ||
        BPF_CORE_READ_INTO(&mode, inode, i_mode) || (mode & 0022) ||
        BPF_CORE_READ_INTO(&ino, inode, i_ino) || !ino ||
        BPF_CORE_READ_INTO(&dev, inode, i_sb, s_dev))
        return 0;
#pragma unroll
    for (__u32 i = 0; i < TRUSTED_COUNT; ++i) {
        __u32 key = i;
        struct identity *id = bpf_map_lookup_elem(&loaders, &key);
        if (id && id->device == dev && id->inode == ino) {
            // The helper reports the global tgid, including inside nested PID namespaces.
            if (i == MONITOR_SLOT)
                return monitor_service(task);
            return (bpf_get_current_pid_tgid() >> 32) == 1;
        }
    }
    return 0;
}

// Only the low 32 bits identify the caller's real UID. Never override a denial.
static __always_inline int restrict_operation(int prior, __u32 denied)
{
    if (prior)
        return prior;
    __u32 key = 0;
    const __u32 *mode = bpf_map_lookup_elem(&policy, &key);
    if (mode && (*mode & ENFORCE)) {
        if (!(__u32)bpf_get_current_uid_gid()) {
            if (!(*mode & ROOT_GUARD) || (denied == CNT_DENIED_LOAD && trusted()))
                return prior;
            count(denied == CNT_DENIED_LOAD ? CNT_ROOT_LOAD : CNT_ROOT_TRACE);
        }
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

// Resolve the file in the task's mount namespace. A Tungral workload sees
// the pinned project as /work, never as the original host directory.
struct linux_binprm { struct file *file; } __attribute__((preserve_access_index));

#define STARTS(p, s) (bpf_strncmp((p), sizeof(s) - 1, (s)) == 0)
static __always_inline int location(char *p)
{
    if (STARTS(p, "/tmp/") || STARTS(p, "/var/tmp/") || STARTS(p, "/dev/shm/"))
        return CNT_EXEC_TEMP;
    if (!STARTS(p, "/home/"))
        return -1;
    for (int i = 6; i < 71; i++) {
        if (!p[i])
            break;
        if (p[i] != '/')
            continue;
        char *sub = &p[i];
        if (STARTS(sub, "/Downloads/"))
            return CNT_EXEC_DOWNLOAD;
        if (STARTS(sub, "/.local/bin/") || STARTS(sub, "/.config/autostart/") ||
            STARTS(sub, "/.local/share/applications/") || STARTS(sub, "/.config/systemd/user/") ||
            STARTS(sub, "/.config/environment.d/") || STARTS(sub, "/.bash_profile\0") ||
            STARTS(sub, "/.bash_login\0") || STARTS(sub, "/.zshenv\0") || STARTS(sub, "/.xsessionrc\0") ||
            STARTS(sub, "/.bashrc\0") || STARTS(sub, "/.profile\0") || STARTS(sub, "/.zshrc\0"))
            return CNT_EXEC_START;
        break;
    }
    return -1;
}

SEC("lsm.s/bprm_check_security")
int execute(__u64 *ctx)
{
    int prior = ctx[1];
    if (prior || !(__u32)bpf_get_current_uid_gid())
        return prior;
    struct linux_binprm *bprm = (void *)ctx[0];
    char path[320] = {};
    int type = bpf_d_path(&bprm->file->f_path, path, sizeof(path)) < 1
        ? CNT_EXEC_UNKNOWN : location(path);
    if (type >= 0) {
        count(type);
        __u32 key = 0;
        const __u32 *mode = bpf_map_lookup_elem(&policy, &key);
        if (mode && (*mode & EXEC_BLOCK)) {
            count(CNT_EXEC_DENY);
            return -EACCES;
        }
    }
    return prior;
}

char LICENSE[] SEC("license") = "GPL";
