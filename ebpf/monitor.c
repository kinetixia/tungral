// SPDX-License-Identifier: MPL-2.0
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <sys/resource.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>
#include "policy.h"

// Without this token the hooks attach but never run.
static int bpf_lsm_active(void)
{
    char list[512];
    FILE *f = fopen("/sys/kernel/security/lsm", "r");
    if (!f) {
        fprintf(stderr, "Cannot read /sys/kernel/security/lsm: %s\n", strerror(errno));
        return 0;
    }
    size_t n = fread(list, 1, sizeof(list) - 1, f);
    int failed = ferror(f) || !feof(f);
    fclose(f);
    if (failed) {
        fputs("Cannot read /sys/kernel/security/lsm\n", stderr);
        return 0;
    }
    list[n] = 0;
    for (char *name = strtok(list, ",\n"); name; name = strtok(NULL, ",\n"))
        if (!strcmp(name, "bpf"))
            return 1;
    fputs("bpf is not in the active LSM list, so the hooks cannot run. "
          "Add bpf to the lsm= kernel argument.\n", stderr);
    return 0;
}

static int arguments(const struct btf *btf, const char *name)
{
    int id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
    if (id < 0)
        return -1;
    const struct btf_type *fn = btf__type_by_id(btf, id);
    const struct btf_type *proto = btf__type_by_id(btf, fn->type);
    return proto && btf_is_func_proto(proto) ? btf_vlen(proto) : -1;
}

// Freeze the selected mode before attaching any hook. Changing it requires a new loader.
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

static int snapshot(int map, unsigned long long v[COUNTER_COUNT])
{
    for (unsigned int i = 0; i < COUNTER_COUNT; i++)
        if (bpf_map_lookup_elem(map, &i, &v[i]))
            return -1;
    return 0;
}

// Prove that attached hooks run. Root is never denied, so the evidence is counter growth.
// The counters are system wide: growth can include other processes, no growth cannot be explained.
static int self_test(int map)
{
    static const struct { unsigned int counter; const char *hook; } expected[] = {
        {CNT_FILE_OPEN, "file_open"}, {CNT_SOCKET_CREATE, "socket_post_create"},
        {CNT_BPF_CALL, "bpf"}, {CNT_PTRACE_CHECK, "ptrace_access_check"},
    };
    unsigned long long before[COUNTER_COUNT], after[COUNTER_COUNT];
    if (snapshot(map, before))
        return -1;
    int file = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (file >= 0)
        close(file);
    int sock = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock >= 0)
        close(sock);
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    if (child < 0)
        return -1;
    // A read-mode check, which Yama's ptrace_scope does not refuse before the BPF hook.
    char link[32], target[1];
    snprintf(link, sizeof(link), "/proc/%d/exe", (int)child);
    ssize_t seen = readlink(link, target, sizeof(target));
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    if (file < 0 || sock < 0 || seen < 0 || snapshot(map, after)) {
        fputs("LSM self-test operations failed\n", stderr);
        return -1;
    }
    int result = 0;
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++)
        if (after[expected[i].counter] <= before[expected[i].counter]) {
            fprintf(stderr, "LSM hook %s did not run\n", expected[i].hook);
            result = -1;
        }
    return result;
}

static int publish(int map, const char *mode)
{
    unsigned long long v[COUNTER_COUNT];
    if (snapshot(map, v))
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

// Delay the systemd start barrier until all links exist and the self-test has passed.
static int ready(void)
{
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path)
        return 0;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t n = strlen(path);
    if (n < 2 || n >= sizeof(addr.sun_path) || (*path != '/' && *path != '@'))
        return -1;
    memcpy(addr.sun_path, path, n);
    if (*path == '@')
        addr.sun_path[0] = 0;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    static const char message[] = "READY=1";
    ssize_t sent = sendto(fd, message, sizeof(message) - 1, MSG_NOSIGNAL,
                          (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + n);
    close(fd);
    return sent == (ssize_t)sizeof(message) - 1 ? 0 : -1;
}

// A report that cannot be written must not release the links and end enforcement.
static void report(int map, const char *mode, int *healthy)
{
    int ok = !publish(map, mode);
    if (ok == *healthy)
        return;
    *healthy = ok;
    if (ok)
        fputs("LSM report published again\n", stderr);
    else
        fprintf(stderr, "Cannot publish the LSM report: %s. The hooks stay attached.\n",
                strerror(errno));
}

// Exit status EX_CONFIG marks errors that a restart cannot fix.
int main(int argc, char **argv)
{
    const struct rlimit zero = {0, 0};
    if (setrlimit(RLIMIT_CORE, &zero) != 0)
        return EXIT_FAILURE;
    if (argc != 2) {
        fputs("Usage: tungral-monitor OBJECT\n", stderr);
        return EX_CONFIG;
    }
    const char *mode = getenv("TUNGRAL_LSM_MODE");
    if (!mode)
        mode = "enforce";
    if (strcmp(mode, "monitor") && strcmp(mode, "enforce")) {
        fputs("TUNGRAL_LSM_MODE must be monitor or enforce\n", stderr);
        return EX_CONFIG;
    }
    if (!bpf_lsm_active())
        return EX_CONFIG;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj)
        return errno == ENOENT ? EX_CONFIG : EXIT_FAILURE;
    struct btf *btf = btf__load_vmlinux_btf();
    if (!btf) {
        fputs("Unsupported BTF: cannot load the kernel types\n", stderr);
        return EX_CONFIG;
    }
    int n = arguments(btf, "bpf_lsm_bpf");
    if ((n != 3 && n != 4) || arguments(btf, "bpf_lsm_file_open") != 1 ||
        arguments(btf, "bpf_lsm_socket_post_create") != 5 ||
        arguments(btf, "bpf_lsm_ptrace_access_check") != 2 ||
        arguments(btf, "bpf_lsm_sb_mount") != 5 ||
        arguments(btf, "bpf_lsm_kernel_read_file") != 3) {
        fputs("Unsupported BTF or missing BPF LSM\n", stderr);
        return EX_CONFIG;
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
    if (fd < 0 || self_test(fd))
        return EXIT_FAILURE;
    int healthy = 1;
    report(fd, mode, &healthy);
    if (ready()) {
        fputs("Cannot signal LSM readiness\n", stderr);
        return EXIT_FAILURE;
    }
    for (;;) {
        sleep(5);
        report(fd, mode, &healthy);
    }
}
