// SPDX-License-Identifier: MPL-2.0
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    if (getuid() != 65534 || access("/dev/tpm0", F_OK) == 0 ||
        access("/dev/tpmrm0", F_OK) == 0 ||
        access("/proc/sys/kernel/hostname", R_OK) == 0 ||
        access("/proc/sys/kernel/random/boot_id", R_OK) == 0) {
        fputs("Unexpected guest UID or access to a restricted device or kernel setting\n", stderr);
        return 1;
    }
    puts("GVISOR_ISOLATED");
    return 0;
}
