// SPDX-License-Identifier: MPL-2.0
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/mount.h>
#include <unistd.h>

static void denied(int result, int expected, const char *name)
{
    if (result != -1 || errno != expected) {
        fprintf(stderr, "%s: result=%d errno=%d\n", name, result, errno);
        exit(EXIT_FAILURE);
    }
}

int main(void)
{
    int fd = open("/tmp/write-test", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || close(fd))
        return EXIT_FAILURE;
    denied(open("/proc/self/status", O_RDONLY), EACCES, "landlock");
    denied(socket(AF_INET, SOCK_DGRAM, 0), EPERM, "udp");
    denied(socket(AF_UNIX, SOCK_STREAM, 0), EPERM, "unix");
    denied(mount(NULL, "/", NULL, MS_REMOUNT, NULL), EPERM, "mount");
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (tcp < 0)
        return EXIT_FAILURE;
    close(tcp);
    puts("ISOLATION_OK");
    return EXIT_SUCCESS;
}
