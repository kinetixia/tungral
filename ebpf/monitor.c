// SPDX-License-Identifier: MPL-2.0
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <sys/resource.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "policy.h"

static int arguments(const struct btf *btf, const char *name)
{
    int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
    if (id < 0)
        return -1;
    const struct btf_type *fn = btf__type_by_id(btf, id);
    const struct btf_type *proto = btf__type_by_id(btf, fn->type);
    return proto && btf_is_func_proto(proto) ? btf_vlen(proto) : -1;
}

static int configure(struct bpf_object *obj, unsigned int mode)
{
    unsigned int key = 0;
    int fd = bpf_object__find_map_fd_by_name(obj, "policy");
    if (fd < 0 || bpf_map_update_elem(fd, &key, &mode, BPF_ANY) || bpf_map_freeze(fd)) {
        fputs("Cannot set and freeze LSM policy\n", stderr);
        return -1;
    }
    return 0;
}

static int publish(int map, const char *mode)
{
    unsigned long long v[COUNTER_COUNT];
    for (unsigned int i = 0; i < COUNTER_COUNT; i++)
        if (bpf_map_lookup_elem(map, &i, &v[i]))
            return -1;
    FILE *f = fopen("next", "w");
    if (!f)
        return -1;
    int n = fprintf(f, "{\"file\":%llu,\"socket\":%llu,\"bpf\":%llu,"
                    "\"ptrace\":%llu,\"mount\":%llu,\"kernel_read\":%llu,"
                    "\"mode\":\"%s\",\"denied_bpf_load\":%llu,\"denied_ptrace_attach\":%llu}\n",
                    v[CNT_FILE_OPEN], v[CNT_SOCKET_CREATE], v[CNT_BPF_CALL], v[CNT_PTRACE_CHECK],
                    v[CNT_SB_MOUNT], v[CNT_KERNEL_READ], mode, v[CNT_DENIED_LOAD], v[CNT_DENIED_ATTACH]);
    if (fclose(f) || n < 0)
        return -1;
    return rename("next", "status.json");
}

int main(int argc, char **argv)
{
    const struct rlimit zero = {0, 0};
    if (setrlimit(RLIMIT_CORE, &zero) != 0)
        return EXIT_FAILURE;
    if (argc != 2)
        return EXIT_FAILURE;
    const char *mode = getenv("TUNGRAL_LSM_MODE");
    if (!mode)
        mode = "monitor";
    if (strcmp(mode, "monitor") && strcmp(mode, "enforce")) {
        fputs("TUNGRAL_LSM_MODE must be monitor or enforce\n", stderr);
        return EXIT_FAILURE;
    }
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    struct btf *btf = btf__load_vmlinux_btf();
    if (!obj || !btf)
        return EXIT_FAILURE;
    int n = arguments(btf, "bpf_lsm_bpf");
    if ((n != 3 && n != 4) || arguments(btf, "bpf_lsm_file_open") != 1 ||
        arguments(btf, "bpf_lsm_socket_post_create") != 5 ||
        arguments(btf, "bpf_lsm_ptrace_access_check") != 2 ||
        arguments(btf, "bpf_lsm_sb_mount") != 5 ||
        arguments(btf, "bpf_lsm_kernel_read_file") != 3) {
        fputs("Unsupported BTF or missing BPF LSM\n", stderr);
        return EXIT_FAILURE;
    }
    btf__free(btf);
    struct bpf_program *skip = bpf_object__find_program_by_name(obj, n == 3 ? "bpf4" : "bpf3");
    if (!skip || bpf_program__set_autoload(skip, false) || bpf_object__load(obj))
        return EXIT_FAILURE;
    if (configure(obj, strcmp(mode, "enforce") == 0 ? ENFORCE : MONITOR))
        return EXIT_FAILURE;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        if (prog != skip && !bpf_program__attach_lsm(prog))
            return EXIT_FAILURE;
    }
    // Links expire with the process descriptors. Nothing is pinned in bpffs.
    int fd = bpf_object__find_map_fd_by_name(obj, "counts");
    while (fd >= 0 && !publish(fd, mode))
        sleep(5);
    return EXIT_FAILURE;
}
