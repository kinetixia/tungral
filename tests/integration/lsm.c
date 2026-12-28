// SPDX-License-Identifier: MPL-2.0
// Disposable guest only. Test a parent's access to its own paused child.
#include <errno.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "monitor") && strcmp(argv[1], "enforce")))
        return 2;
    int restricted = getuid() != 0 && !strcmp(argv[1], "enforce");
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

    // Empty attributes cannot load a program. Verify attribution in the LSM counters.
    union bpf_attr attr = {0};
    long result = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    int bpf_error = errno;
    printf("uid=%u mode=%s ptrace=%s bpf_errno=%d\n", getuid(), argv[1],
           attached ? "allowed" : denied ? "denied" : "unexpected", bpf_error);
    if (restricted)
        return !(denied && result == -1 && bpf_error == EPERM);
    return !attached;
}
