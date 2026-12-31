// SPDX-License-Identifier: MPL-2.0
#define _GNU_SOURCE
#include <sys/sysmacros.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <sys/resource.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <signal.h>
#include <stddef.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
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
// Reference the exact regular files so an old inode cannot be reused while
// it is trusted. The table is private to the attached programs and loader.
static int trust_fd = -1;
static int references[TRUSTED_COUNT] = {-1, -1, -1};
static int trust_ok;

static int system_manager(void)
{
    char path[128];
    ssize_t n = readlink("/proc/1/exe", path, sizeof(path) - 1);
    if (n <= 0)
        return 0;
    path[n] = 0;
    return !strcmp(path, "/usr/lib/systemd/systemd") ||
           !strcmp(path, "/usr/lib/systemd/systemd (deleted)");
}

static int refresh_loaders(void)
{
    const char *names[TRUSTED_COUNT] = {
        [SYSTEMD_SLOT] = "/usr/lib/systemd/systemd",
        [MONITOR_SLOT] = "/usr/local/libexec/tungral/tungral-monitor",
        [RUNNING_MANAGER_SLOT] = "/proc/1/exe"
    };
    int ok = 1;
    for (__u32 i = 0; i < TRUSTED_COUNT; ++i) {
        int fd = open(names[i], O_PATH | O_CLOEXEC | (i == RUNNING_MANAGER_SLOT ? 0 : O_NOFOLLOW));
        struct stat st;
        struct identity id = {0};
        struct statfs fs;
        // A Btrfs subvolume's stat device need not match the superblock seen by the hook.
        int have_fs = fd >= 0 && !fstatfs(fd, &fs);
        if (have_fs && fs.f_type == BTRFS_SUPER_MAGIC) {
            fputs("Root guard does not support Btrfs loader identities\n", stderr);
            ok = 0;
        } else if (have_fs && (i != RUNNING_MANAGER_SLOT || system_manager()) &&
            !fstat(fd, &st) &&
            S_ISREG(st.st_mode) && !st.st_uid &&
            (st.st_mode & 0111) && !(st.st_mode & 0022)) {
            id.inode = st.st_ino;
            id.device = (major(st.st_dev) << 20) | minor(st.st_dev);
        } else if (i != RUNNING_MANAGER_SLOT) {
            ok = 0;
        }
        if (bpf_map_update_elem(trust_fd, &i, &id, BPF_ANY)) {
            if (fd >= 0)
                close(fd);
            ok = 0;
            continue;
        }
        if (references[i] >= 0)
            close(references[i]);
        references[i] = fd;
    }
    trust_ok = ok;
    return ok ? 0 : -1;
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

// Pinned links keep enforcing without the loader. Each start pins a new numbered set and removes
// the older ones only after the new set is attached and tested.
#define PIN_ROOT "/sys/fs/bpf/tungral"

static const struct { const char *pin, *hook; } hooks[] = {
    {"files", "file_open"}, {"sockets", "socket_post_create"}, {"bpf", "bpf"},
    {"trace", "ptrace_access_check"}, {"mounts", "sb_mount"}, {"kernel_files", "kernel_read_file"},
    {"execute", "bprm_check_security"},
};
#define HOOKS (sizeof(hooks) / sizeof(hooks[0]))

// The lock is held until the process ends, so a detach cannot run beside a loader.
static int lock_pins(void)
{
    struct statfs fs;
    struct stat st;
    int fd = open(PIN_ROOT, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstatfs(fd, &fs) || fs.f_type != BPF_FS_MAGIC || fstat(fd, &st) || st.st_uid != 0 ||
        (st.st_mode & 077)) {
        fputs(PIN_ROOT " is not a root-only directory on bpffs\n", stderr);
        close(fd);
        errno = EPERM;
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        fputs("Another LSM loader holds " PIN_ROOT "\n", stderr);
        close(fd);
        return -1;
    }
    return fd;
}

// A removed and recreated directory is another one, which the lock does not cover.
static int holds(int lock)
{
    struct stat held, current;
    return !fstat(lock, &held) && !lstat(PIN_ROOT, &current) && held.st_dev == current.st_dev &&
           held.st_ino == current.st_ino;
}

static int set_path(char *out, size_t size, const char *set, const char *name)
{
    int n = snprintf(out, size, PIN_ROOT "/%s/%s", set, name);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

static int pinned(const char *set)
{
    char path[512];
    for (size_t i = 0; i < HOOKS; i++)
        if (set_path(path, sizeof(path), set, hooks[i].pin) || access(path, F_OK))
            return 0;
    return !set_path(path, sizeof(path), set, "policy") && !access(path, F_OK);
}

static int pin_set(struct bpf_object *obj, struct bpf_link *const *links, char *set, size_t size)
{
    char path[512];
    unsigned int n;
    for (n = 1; n < 100000; n++) {
        snprintf(set, size, "set-%u", n);
        snprintf(path, sizeof(path), PIN_ROOT "/%s", set);
        if (!mkdir(path, 0700))
            break;
        if (errno != EEXIST)
            return -1;
    }
    if (n == 100000)
        return -1;
    for (size_t i = 0; i < HOOKS; i++)
        if (set_path(path, sizeof(path), set, hooks[i].pin) ||
            bpf_obj_pin(bpf_link__fd(links[i]), path))
            return -1;
    int fd = bpf_object__find_map_fd_by_name(obj, "policy");
    return set_path(path, sizeof(path), set, "policy") || bpf_obj_pin(fd, path) ? -1 : 0;
}

static int pinned_mode(const char *set, unsigned int *mode)
{
    char path[512], link[64], target[64];
    unsigned int key = 0;
    if (set_path(path, sizeof(path), set, "policy"))
        return -1;
    int fd = bpf_obj_get(path);
    if (fd < 0)
        return -1;
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, target, sizeof(target) - 1);
    target[n > 0 ? n : 0] = 0;
    struct bpf_map_info info = {0};
    __u32 len = sizeof(info);
    int result = strstr(target, "bpf-map") && !bpf_map_get_info_by_fd(fd, &info, &len) &&
                 info.value_size == sizeof(*mode) && info.type == BPF_MAP_TYPE_ARRAY &&
                 info.key_size == sizeof(key) ? bpf_map_lookup_elem(fd, &key, mode) : -1;
    close(fd);
    return result;
}

static int remove_set(const char *set)
{
    char path[512];
    snprintf(path, sizeof(path), PIN_ROOT "/%s", set);
    DIR *dir = opendir(path);
    if (!dir)
        return -1;
    int result = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..") &&
            unlinkat(dirfd(dir), entry->d_name, 0))
            result = -1;
    closedir(dir);
    return rmdir(path) || result ? -1 : 0;
}

// Removes every set except `keep`. A removal of enforcement by a monitor set is logged.
static int remove_sets(const char *keep, unsigned int mode)
{
    DIR *dir = opendir(PIN_ROOT);
    if (!dir)
        return -1;
    int result = 0, replaced = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..") ||
            (keep && !strcmp(entry->d_name, keep)))
            continue;
        unsigned int old = MONITOR;
        if (!pinned_mode(entry->d_name, &old) && (old & ENFORCE))
            replaced = 1;
        if (remove_set(entry->d_name))
            result = -1;
    }
    closedir(dir);
    if (keep && mode == MONITOR && replaced)
        fputs("Replaced the pinned enforce set with a monitor set, as TUNGRAL_LSM_MODE=monitor "
              "requests. No operation is denied.\n", stderr);
    return result;
}

static int detach(void)
{
    struct stat st;
    if (lstat(PIN_ROOT, &st) && errno == ENOENT) {
        puts("No LSM links are pinned.");
        return EXIT_SUCCESS;
    }
    if (lock_pins() < 0 || remove_sets(NULL, MONITOR) || rmdir(PIN_ROOT)) {
        fputs("Cannot detach. Stop tungral-lsm.service first and run this as root.\n", stderr);
        return EXIT_FAILURE;
    }
    puts("Detached the pinned LSM links.");
    return EXIT_SUCCESS;
}

enum verdict { SET_ABSENT, SET_PARTIAL, SET_FOREIGN, SET_MONITOR, SET_ENFORCE, SET_UNREADABLE };

// A pin counts only when it is a BPF LSM link on the expected hook, its program carries the
// expected name and the deciding programs read the pinned policy map.
static enum verdict verify_set(const char *set, const struct btf *btf)
{
    char path[512], proc[64], target[64], name[64];
    unsigned int key = 0, mode = MONITOR;
    struct bpf_map_info map = {0};
    __u32 length = sizeof(map);
    if (set_path(path, sizeof(path), set, "policy"))
        return SET_FOREIGN;
    int policy = bpf_obj_get(path);
    if (policy < 0)
        return errno == ENOENT ? SET_PARTIAL : SET_UNREADABLE;
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", policy);
    ssize_t n = readlink(proc, target, sizeof(target) - 1);
    target[n > 0 ? n : 0] = 0;
    enum verdict result = SET_FOREIGN;
    if (!strstr(target, "bpf-map") || bpf_map_get_info_by_fd(policy, &map, &length) ||
        strcmp(map.name, "policy") || map.type != BPF_MAP_TYPE_ARRAY ||
        map.key_size != sizeof(key) || map.value_size != sizeof(mode) || bpf_map_lookup_elem(policy, &key, &mode))
        goto done;
    for (size_t i = 0; i < HOOKS; i++) {
        if (set_path(path, sizeof(path), set, hooks[i].pin))
            goto done;
        int fd = bpf_obj_get(path);
        if (fd < 0) {
            result = errno == ENOENT ? SET_PARTIAL : SET_UNREADABLE;
            goto done;
        }
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        n = readlink(proc, target, sizeof(target) - 1);
        target[n > 0 ? n : 0] = 0;
        struct bpf_link_info link = {0};
        length = sizeof(link);
        int bad = !strstr(target, "bpf-link") || bpf_link_get_info_by_fd(fd, &link, &length);
        close(fd);
        snprintf(name, sizeof(name), "bpf_lsm_%s", hooks[i].hook);
        if (bad || link.type != BPF_LINK_TYPE_TRACING ||
            link.tracing.attach_type != BPF_LSM_MAC ||
            (int)link.tracing.target_btf_id != btf__find_by_name_kind(btf, name, BTF_KIND_FUNC))
            goto done;
        int prog = bpf_prog_get_fd_by_id(link.prog_id);
        if (prog < 0) {
            result = SET_UNREADABLE;
            goto done;
        }
        __u32 maps[8] = {0};
        struct bpf_prog_info info = {0};
        info.nr_map_ids = 8;
        info.map_ids = (__u64)(unsigned long)maps;
        length = sizeof(info);
        bad = bpf_prog_get_info_by_fd(prog, &info, &length);
        close(prog);
        int decides = !strcmp(hooks[i].pin, "bpf") || !strcmp(hooks[i].pin, "trace") ||
                      !strcmp(hooks[i].pin, "execute");
        int reads = 0;
        for (unsigned int j = 0; j < 8 && j < info.nr_map_ids; j++)
            reads |= maps[j] == map.id;
        size_t stem = strlen(hooks[i].pin);
        if (bad || info.type != BPF_PROG_TYPE_LSM || strncmp(info.name, hooks[i].pin, stem) ||
            (decides && !reads))
            goto done;
    }
    result = (mode & ENFORCE) ? SET_ENFORCE : SET_MONITOR;
done:
    close(policy);
    return result;
}

// Prints what the kernel holds: enforce, monitor, partial, foreign or absent. The exit status is
// nonzero when the state cannot be read.
static int verify(int execution)
{
    static const char *const words[] = {"absent", "partial", "foreign", "monitor", "enforce"};
    enum verdict best = SET_ABSENT;
    DIR *dir = opendir(PIN_ROOT);
    if (!dir) {
        if (errno != ENOENT)
            return EXIT_FAILURE;
        puts(words[best]);
        return EXIT_SUCCESS;
    }
    struct btf *btf = btf__load_vmlinux_btf();
    if (!btf) {
        closedir(dir);
        return EXIT_FAILURE;
    }
    int unreadable = 0, sets = 0;
    unsigned int flags = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
            continue;
        enum verdict found = verify_set(entry->d_name, btf);
        sets++;
        if (execution && (found < SET_MONITOR || pinned_mode(entry->d_name, &flags)))
            unreadable = 1;
        if (found == SET_UNREADABLE)
            unreadable = 1;
        else if (found > best)
            best = found;
    }
    closedir(dir);
    btf__free(btf);
    if (execution) {
        if (unreadable || sets != 1 || best < SET_MONITOR)
            return EXIT_FAILURE;
        if (execution == 2)
            puts(flags & ROOT_GUARD ? "on" : "off");
        else
            puts(flags & EXEC_BLOCK ? "block" : "alert");
        return EXIT_SUCCESS;
    }
    // One enforcing set denies, whatever else cannot be read.
    if (unreadable && best != SET_ENFORCE)
        return EXIT_FAILURE;
    puts(words[best]);
    return EXIT_SUCCESS;
}

static int snapshot(int map, unsigned long long v[COUNTER_COUNT])
{
    for (unsigned int i = 0; i < COUNTER_COUNT; i++)
        if (bpf_map_lookup_elem(map, &i, &v[i]))
            return -1;
    return 0;
}

// Prove that attached hooks run. Use read-mode ptrace only, also under root restrictions.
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
                    "\"mode\":\"%s\",\"denied_bpf_load\":%llu,\"denied_ptrace_attach\":%llu,"
                    "\"exec_policy\":\"%s\",\"exec_tmp\":%llu,\"exec_downloads\":%llu,"
                    "\"exec_startup\":%llu,\"exec_unresolved\":%llu,\"exec_denied\":%llu,"
                    "\"root_guard\":%s,\"trusted_loaders_ready\":%s,"
                    "\"denied_root_load\":%llu,\"denied_root_trace\":%llu}\n",
                    v[CNT_FILE_OPEN], v[CNT_SOCKET_CREATE], v[CNT_BPF_CALL], v[CNT_PTRACE_CHECK],
                    v[CNT_SB_MOUNT], v[CNT_KERNEL_READ], mode, v[CNT_DENIED_LOAD], v[CNT_DENIED_ATTACH],
                    getenv("TUNGRAL_EXEC_POLICY") ?: "alert", v[CNT_EXEC_TEMP], v[CNT_EXEC_DOWNLOAD],
                    v[CNT_EXEC_START], v[CNT_EXEC_UNKNOWN], v[CNT_EXEC_DENY],
                    trust_fd >= 0 ? "true" : "false", trust_ok ? "true" : "false",
                    v[CNT_ROOT_LOAD], v[CNT_ROOT_TRACE]);
    if (fclose(f) || n < 0)
        return -1;
    return rename("next", "status.json");
}

// READY delays the systemd start barrier until all links exist and the self-test has passed.
// WATCHDOG follows a completed pass of the loop, so a loader that hangs is restarted.
static int notify(const char *message)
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
    size_t length = strlen(message);
    ssize_t sent = sendto(fd, message, length, MSG_NOSIGNAL,
                          (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + n);
    close(fd);
    return sent == (ssize_t)length ? 0 : -1;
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
    if (argc == 2 && !strcmp(argv[1], "--detach"))
        return detach();
    if (argc == 2 && !strcmp(argv[1], "--verify"))
        return verify(0);
    if (argc == 2 && !strcmp(argv[1], "--verify-exec"))
        return verify(1);
    if (argc == 2 && !strcmp(argv[1], "--verify-root"))
        return verify(2);
    // With --handover the process exits once the set is pinned.
    int handover = argc == 3 && !strcmp(argv[2], "--handover");
    if (argc != 2 && !handover) {
        fputs("Usage: tungral-monitor OBJECT [--handover] | --verify | --verify-exec | --verify-root | --detach\n", stderr);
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
        fputs("Cannot load the kernel types (/sys/kernel/btf/vmlinux). The kernel needs "
              "CONFIG_DEBUG_INFO_BTF. No hook is attached.\n", stderr);
        return EX_CONFIG;
    }
    int n = arguments(btf, "bpf_lsm_bpf");
    if ((n != 3 && n != 4) || arguments(btf, "bpf_lsm_file_open") != 1 ||
        arguments(btf, "bpf_lsm_socket_post_create") != 5 ||
        arguments(btf, "bpf_lsm_ptrace_access_check") != 2 ||
        arguments(btf, "bpf_lsm_sb_mount") != 5 ||
        arguments(btf, "bpf_lsm_bprm_check_security") != 1 ||
        arguments(btf, "bpf_lsm_kernel_read_file") != 3) {
        fputs("Unsupported BTF or missing BPF LSM\n", stderr);
        return EX_CONFIG;
    }
    btf__free(btf);
    struct bpf_program *skip = bpf_object__find_program_by_name(obj, n == 3 ? "bpf4" : "bpf3");
    if (!skip || bpf_program__set_autoload(skip, false) || bpf_object__load(obj))
        return EXIT_FAILURE;
    unsigned int selected = strcmp(mode, "enforce") == 0 ? ENFORCE : MONITOR;
    const char *exec = getenv("TUNGRAL_EXEC_POLICY");
    if (exec && strcmp(exec, "alert")) {
        if (strcmp(exec, "block") || !selected) {
            fputs("Execution blocking requires enforce mode and TUNGRAL_EXEC_POLICY=block\n", stderr);
            return EX_CONFIG;
        }
        selected |= EXEC_BLOCK;
    }
    const char *root = getenv("TUNGRAL_ROOT_GUARD");
    if (root && strcmp(root, "off")) {
        if (strcmp(root, "on") || !(selected & ENFORCE) || handover || getppid() != 1) {
            fputs("Root restrictions require a supervised enforcing loader\n", stderr);
            return EX_CONFIG;
        }
        trust_fd = bpf_object__find_map_fd_by_name(obj, "loaders");
        if (trust_fd < 0 || refresh_loaders()) {
            fputs("Cannot verify trusted root executables\n", stderr);
            return EXIT_FAILURE;
        }
        selected |= ROOT_GUARD;
    }
    if (configure(obj, selected))
        return EXIT_FAILURE;
    if (mkdir(PIN_ROOT, 0700) && errno != EEXIST) {
        fprintf(stderr, "Cannot create " PIN_ROOT ": %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    int lock = lock_pins();
    if (lock < 0)
        return EXIT_FAILURE;
    static struct bpf_link *links[HOOKS];
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        if (prog == skip)
            continue;
        const char *name = bpf_program__name(prog);
        size_t i = 0;
        while (i < HOOKS && strncmp(name, hooks[i].pin, strlen(hooks[i].pin)))
            i++;
        if (i == HOOKS || !(links[i] = bpf_program__attach_lsm(prog))) {
            fprintf(stderr, "Cannot attach the program %s\n", name);
            return EXIT_FAILURE;
        }
    }
    for (size_t i = 0; i < HOOKS; i++)
        if (!links[i]) {
            fprintf(stderr, "The object has no program for the hook %s\n", hooks[i].hook);
            return EXIT_FAILURE;
        }
    int fd = bpf_object__find_map_fd_by_name(obj, "counts");
    if (fd < 0 || self_test(fd))
        return EXIT_FAILURE;
    static char set[32];
    if (pin_set(obj, links, set, sizeof(set))) {
        fprintf(stderr, "Cannot pin the LSM links: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    if (remove_sets(set, selected))
        fputs("Cannot remove an older pinned set\n", stderr);
    if (handover)
        return EXIT_SUCCESS;
    // The unit's note of an earlier failure. The working directory is the runtime directory here,
    // not in a handover.
    if (unlink("failed") && errno != ENOENT)
        fprintf(stderr, "Cannot remove the note of an earlier failure: %s\n", strerror(errno));
    int healthy = 1;
    report(fd, mode, &healthy);
    if (notify("READY=1")) {
        fputs("Cannot signal LSM readiness\n", stderr);
        return EXIT_FAILURE;
    }
    for (;;) {
        sleep(5);
        if (trust_fd >= 0) {
            int before = trust_ok;
            refresh_loaders();
            if (before != trust_ok)
                fputs(trust_ok ? "Root loader identities restored\n" :
                      "Root loader identity refresh failed\n", stderr);
        }
        if (!pinned(set)) {
            fputs("The pinned LSM links were removed, pinning them again\n", stderr);
            if (mkdir(PIN_ROOT, 0700) && errno != EEXIST)
                return EXIT_FAILURE;
            if (!holds(lock)) {
                close(lock);
                if ((lock = lock_pins()) < 0)
                    return EXIT_FAILURE;
            }
            if (pin_set(obj, links, set, sizeof(set)))
                return EXIT_FAILURE;
        }
        report(fd, mode, &healthy);
        // Without WatchdogSec= systemd ignores this. A failed send ends in a restart.
        notify("WATCHDOG=1");
    }
}
