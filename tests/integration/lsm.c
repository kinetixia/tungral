// SPDX-License-Identifier: MPL-2.0
// Disposable guest only. Test a parent's access to its own paused child.
#include <errno.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef CHECK_CALLER
// No instructions. Distinguish an LSM refusal from invalid input.
// Terminate before the test executable can start any services.
__attribute__((constructor)) static void check_caller(void)
{
    union bpf_attr request = {
        .prog_type = BPF_PROG_TYPE_SOCKET_FILTER,
        .license = (uintptr_t)"MPL-2.0"
    };
    syscall(SYS_bpf, BPF_PROG_LOAD, &request, sizeof(request));
    _exit(errno == EPERM ? 77 : errno == E2BIG || errno == EINVAL ? 78 : 100 + errno);
}
#else
int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "monitor") && strcmp(argv[1], "enforce") && strcmp(argv[1], "root"))) {
        fputs("Usage: probe monitor|enforce|root\n", stderr);
        return 2;
    }
    int restricted = !strcmp(argv[1], "root") || (getuid() != 0 && !strcmp(argv[1], "enforce"));
    pid_t child = fork();
    if (child < 0)
        return 2;
    if (!child) {
        pause();
        _exit(0);
    }
    int attached = ptrace(PTRACE_ATTACH, child, NULL, NULL) == 0;
    int denied = !attached && errno == EPERM;
    if (attached) {
        waitpid(child, NULL, 0);
        ptrace(PTRACE_DETACH, child, NULL, NULL);
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);

    // Load and close a two-instruction socket filter without attaching it.
    const struct bpf_insn program[] = {
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT }
    };
    union bpf_attr attr = {
        .prog_type = BPF_PROG_TYPE_SOCKET_FILTER,
        .insn_cnt = sizeof(program) / sizeof(program[0]),
        .insns = (uintptr_t)program,
        .license = (uintptr_t)"MPL-2.0"
    };
    long result = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    int bpf_error = result < 0 ? errno : 0;
    if (result >= 0)
        close((int)result);
    if (!restricted && getuid() == 0 && result < 0) {
        perror("root BPF program load");
        return 1;
    }
    printf("uid=%u mode=%s ptrace=%s bpf_errno=%d\n", getuid(), argv[1],
           attached ? "allowed" : denied ? "denied" : "unexpected", bpf_error);
    if (restricted)
        return !(denied && result == -1 && bpf_error == EPERM);
    return !attached;
}
#endif
